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
#ifdef HITLS_BSL_HTTP

#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include "bsl_errno.h"
#include "bsl_err_internal.h"
#include "bsl_sal.h"
#include "bsl_uio.h"
#include "bsl_buffer.h"
#include "bsl_http.h"
#include "bsl_http_internal.h"

#define HITLS_HTTP_STATUS_OK 200

/* Return BSL_SUCCESS when no deadline applies or it has not passed yet;
 * BSL_HTTP_ERR_TIMEOUT when it has passed, or the SAL error when the clock is
 * unavailable (fail-closed). */
static int32_t HttpCheckDeadline(HITLS_HTTP_ReqCtx *ctx)
{
    if (ctx->deadline == 0) {
        return BSL_SUCCESS;
    }
    BSL_TIME now = {0};
    int32_t ret = BSL_SAL_SysTimeGet(&now);
    if (ret != BSL_SUCCESS) {
        /* The clock is unavailable: the deadline cannot be enforced. Fail
         * closed with the actual SAL error (not a misleading TIMEOUT). */
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    int64_t nowUtc = 0;
    ret = BSL_SAL_DateToUtcTimeConvert(&now, &nowUtc);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (nowUtc >= ctx->deadline) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_TIMEOUT);
        return BSL_HTTP_ERR_TIMEOUT;
    }
    return BSL_SUCCESS;
}

/* Return the UIO would-block code, or the fatal result of HttpCheckDeadline
 * (BSL_HTTP_ERR_TIMEOUT when the deadline has passed, or the SAL error when the
 * clock is unavailable). The UIO code is passed through unchanged so the caller
 * sees the same "retry later" indication as the underlying transport. */
static int32_t HttpBusyOrTimeout(HITLS_HTTP_ReqCtx *ctx)
{
    int32_t ret = HttpCheckDeadline(ctx);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    return BSL_UIO_IO_BUSY;
}

static char *HttpStrDup(const char *s)
{
    if (s == NULL) {
        return NULL;
    }
    return (char *)BSL_SAL_Dump(s, (uint32_t)strlen(s) + 1);
}

/* Request target: reject whitespace and control characters, which would break
 * the request line framing (RFC 1945 Section 5.1: SP-separated, CRLF-terminated)
 * or allow header injection. The URI character set itself is not validated here
 * - a caller must pass a percent-encoded path. */
static bool HttpHasPathBadChar(const char *s)
{
    for (; *s != '\0'; s++) {
        unsigned char c = (unsigned char)*s;
        /* 0x00-0x1F: control characters (incl. CR/LF header injection).
         * 0x20: SP splits the request line into tokens. 0x7f: DEL. */
        if (c <= 0x20 || c == 0x7f) {
            return true;
        }
    }
    return false;
}

/* Field value: no control characters other than horizontal tab (RFC 7230 field-content). */
static bool HttpHasValueCtlChar(const char *s)
{
    for (; *s != '\0'; s++) {
        unsigned char c = (unsigned char)*s;
        /* 0x00-0x1F: control characters, except HTAB (0x09) which is valid
         * field-content (RFC 7230 field-content); CR/LF would inject headers.
         * 0x7f: DEL. */
        if ((c < 0x20 && c != '\t') || c == 0x7f) {
            return true;
        }
    }
    return false;
}

/* field-name = token (RFC 7230 Section 3.2.6). */
static bool HttpIsValidToken(const char *s)
{
    static const char tchar[] = "!#$%&'*+-.^_`|~"
                                "0123456789"
                                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                "abcdefghijklmnopqrstuvwxyz";
    if (*s == '\0') {
        return false;
    }
    for (; *s != '\0'; s++) {
        /* strchr takes an int that must be representable as unsigned char. */
        if (strchr(tchar, (unsigned char)*s) == NULL) {
            return false;
        }
    }
    return true;
}

static bool HttpStrCaseEqN(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

/* Case-insensitive media type match: a full-string match always passes;
 * otherwise parameters after ';' in the received value are ignored, but only
 * when the expected type carries no parameters itself and the value up to
 * ';' is exactly the expected string. RFC 9110 Section 5.6.6 allows OWS before
 * the ';', so trailing SP/HTAB of that prefix is not compared. */
static bool HttpMediaTypeMatch(const char *value, const char *expected)
{
    if (BSL_SAL_StrcaseCmp(value, expected) == 0) {
        return true;
    }
    if (strchr(expected, ';') != NULL) {
        return false;
    }
    const char *semicolon = strchr(value, ';');
    if (semicolon == NULL) {
        return false;
    }
    size_t prefixLen = (size_t)(semicolon - value);
    while (prefixLen > 0 && (value[prefixLen - 1] == ' ' || value[prefixLen - 1] == '\t')) {
        prefixLen--;
    }
    if (prefixLen != strlen(expected)) {
        return false;
    }
    return HttpStrCaseEqN(value, expected, prefixLen);
}

static bool HttpIsReservedHeader(const char *name)
{
    /* Content-Type/Content-Length are generated by HITLS_HTTP_ReqCtxSetReq;
     * Transfer-Encoding/Connection would conflict with the fixed Content-Length
     * + raw body framing this client emits (RFC 7230 Section 3.3.3). Host is
     * added via HITLS_HTTP_ReqCtxAddHeader like any other header. */
    return BSL_SAL_StrcaseCmp(name, "Content-Type") == 0 || BSL_SAL_StrcaseCmp(name, "Content-Length") == 0 ||
           BSL_SAL_StrcaseCmp(name, "Transfer-Encoding") == 0 || BSL_SAL_StrcaseCmp(name, "Connection") == 0;
}

/* Append a NUL-terminated string to the request header memory UIO. Returns
 * BSL_SUCCESS on success, BSL_MALLOC_FAIL when the memory UIO cannot grow. */
static int32_t HttpHdrAppend(HITLS_HTTP_ReqCtx *ctx, const char *s)
{
    uint32_t written = 0;
    if (BSL_UIO_Puts(ctx->reqHdrMem, s, &written) != BSL_SUCCESS || written != (uint32_t)strlen(s)) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    return BSL_SUCCESS;
}

static const uint8_t *HttpGetRespBody(const HITLS_HTTP_ReqCtx *ctx, uint32_t *len)
{
    if (ctx == NULL || ctx->respMem == NULL || len == NULL) {
        return NULL;
    }
    BSL_BufMem *bm = NULL;
    if (BSL_UIO_Ctrl(ctx->respMem, BSL_UIO_MEM_GET_PTR, (int32_t)sizeof(BSL_BufMem *), &bm) != BSL_SUCCESS ||
        bm == NULL) {
        return NULL;
    }
    *len = (uint32_t)bm->length;
    return (const uint8_t *)bm->data;
}

/* Write the request line "METHOD <path> HTTP/1.0\r\n" into the header memory UIO.
 * Only POST is supported today; adding a method means extending the enum, the
 * check in HITLS_HTTP_ReqCtxNew and this mapping. */
static int32_t HttpWriteRequestLine(HITLS_HTTP_ReqCtx *ctx)
{
    char line[HITLS_HTTP_MAX_PATH_LEN + 32];
    const char *methodStr = "POST"; /* HITLS_HTTP_METHOD_POST. */
    int n = snprintf(line, sizeof(line), "%s %s HTTP/1.0\r\n", methodStr, ctx->path);
    if (n <= 0 || (uint32_t)n >= sizeof(line)) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    return HttpHdrAppend(ctx, line);
}

HITLS_HTTP_ReqCtx *HITLS_HTTP_ReqCtxNew(BSL_UIO *uio, int32_t method, const char *path)
{
    HITLS_HTTP_ReqCtx *ctx = NULL;
    if (uio == NULL || path == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_NULL_INPUT);
        goto EXIT;
    }
    /* Only POST is supported for now; other methods are reserved for extension. */
    if (method != HITLS_HTTP_METHOD_POST) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        goto EXIT;
    }
    if (path[0] == '\0' || strlen(path) > HITLS_HTTP_MAX_PATH_LEN || HttpHasPathBadChar(path)) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        goto EXIT;
    }
    ctx = BSL_SAL_Calloc(1, sizeof(HITLS_HTTP_ReqCtx));
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        goto EXIT;
    }
    ctx->uio = uio;
    ctx->method = method;
    ctx->path = HttpStrDup(path);
    if (ctx->path == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        goto EXIT;
    }
    /* The request header is accumulated in a memory UIO: the request line is
     * written here, custom headers and CT/CL are appended by AddHeader/SetReq.
     * The response body is accumulated in a second memory UIO (grown internally,
     * capped at maxRespLen by the read state handler). */
    ctx->reqHdrMem = BSL_UIO_New(BSL_UIO_MemMethod());
    if (ctx->reqHdrMem == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        goto EXIT;
    }
    ctx->respMem = BSL_UIO_New(BSL_UIO_MemMethod());
    if (ctx->respMem == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        goto EXIT;
    }
    if (HttpWriteRequestLine(ctx) != BSL_SUCCESS) {
        goto EXIT; /* HttpWriteRequestLine already pushed the error. */
    }
    /* No Host header by default: HTTP/1.0 (RFC 1945) does not require one, and
     * the uio peer IP is not a meaningful authority. Callers that need a Host
     * header add it explicitly with HITLS_HTTP_ReqCtxAddHeader before the transfer. */
    ctx->maxRespLen = HITLS_HTTP_DEFAULT_MAX_RESP_LEN;
    ctx->maxHdrLines = HITLS_HTTP_DEFAULT_MAX_RESP_HDR_LINES;
    ctx->maxLineLen = HITLS_HTTP_MAX_LINE_LEN;
    ctx->lineBuf = BSL_SAL_Malloc(ctx->maxLineLen);
    if (ctx->lineBuf == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        goto EXIT;
    }
    ctx->state = HITLS_HTTP_STATE_INIT;
    ctx->firstHdrLine = 1;
    return ctx;
EXIT:
    if (ctx != NULL) {
        BSL_UIO_Free(ctx->respMem);
        BSL_UIO_Free(ctx->reqHdrMem);
        BSL_SAL_FREE(ctx->lineBuf);
        BSL_SAL_FREE(ctx->path);
        BSL_SAL_FREE(ctx);
    }
    return NULL;
}

void HITLS_HTTP_ReqCtxFree(HITLS_HTTP_ReqCtx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    BSL_SAL_FREE(ctx->path);
    BSL_UIO_Free(ctx->reqHdrMem);
    BSL_UIO_Free(ctx->respMem);
    BSL_SAL_FREE(ctx->reqBody.data);
    BSL_SAL_FREE(ctx->expectedCt);
    BSL_SAL_FREE(ctx->respCt);
    BSL_SAL_FREE(ctx->lineBuf);
    BSL_SAL_FREE(ctx);
}

int32_t HITLS_HTTP_ReqCtxSetReq(HITLS_HTTP_ReqCtx *ctx, const char *contentType, const uint8_t *req, uint32_t reqLen)
{
    if (ctx == NULL || contentType == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    if (req == NULL && reqLen != 0) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    /* The request body can be set only once, before the transfer starts; a
     * repeated call (after a completed or in-flight transfer) is rejected. */
    if (ctx->reqSet) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    /* Reject empty and whitespace-only Content-Type: either would emit a
     * degenerate "Content-Type: \r\n" / "Content-Type:  \r\n" framing header
     * (RFC 7231 requires a non-empty media type). */
    const char *ct = contentType;
    while (*ct == ' ' || *ct == '\t') {
        ct++;
    }
    if (*ct == '\0' || strlen(contentType) > HITLS_HTTP_MAX_CONTENT_TYPE_LEN || HttpHasValueCtlChar(contentType)) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    /* Copy the request body before touching the header UIO: an allocation
     * failure then leaves no partial framing header behind. */
    uint8_t *newBody = NULL;
    if (req != NULL && reqLen > 0) {
        newBody = BSL_SAL_Dump(req, reqLen);
        if (newBody == NULL) {
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            return BSL_MALLOC_FAIL;
        }
    }
    /* Append both framing headers in a single write (all-or-nothing): a partial
     * append would leave a stale Content-Type/Content-Length in the header UIO
     * that a retry of SetReq would then duplicate (and, with a different
     * reqLen, would conflict with itself). */
    char line[HITLS_HTTP_MAX_CONTENT_TYPE_LEN + 64];
    int n = snprintf(line, sizeof(line), "Content-Type: %s\r\nContent-Length: %u\r\n", contentType, (unsigned)reqLen);
    if (n <= 0 || (uint32_t)n >= sizeof(line)) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        BSL_SAL_FREE(newBody);
        return BSL_HTTP_ERR_PARAM;
    }
    if (HttpHdrAppend(ctx, line) != BSL_SUCCESS) {
        BSL_SAL_FREE(newBody);
        return BSL_MALLOC_FAIL;
    }
    ctx->reqBody.data = newBody;
    ctx->reqBody.dataLen = reqLen;
    ctx->reqBodySent = 0;
    ctx->reqSet = 1;
    ctx->state = HITLS_HTTP_STATE_INIT;
    return BSL_SUCCESS;
}

int32_t HITLS_HTTP_ReqCtxAddHeader(HITLS_HTTP_ReqCtx *ctx, const char *name, const char *value)
{
    if (ctx == NULL || name == NULL || value == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    /* Headers can only be added while the context is in the INIT (configuration)
     * state, i.e. before the transfer starts. */
    if (ctx->state != HITLS_HTTP_STATE_INIT) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    if (strlen(name) > HITLS_HTTP_MAX_HDR_NAME_LEN || strlen(value) > HITLS_HTTP_MAX_HDR_VALUE_LEN) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    if (!HttpIsValidToken(name) || HttpHasValueCtlChar(value)) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    if (HttpIsReservedHeader(name)) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    if (ctx->reqHdrCount >= ctx->maxHdrLines) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    /* Append "name: value\r\n" directly into the header memory UIO. */
    char line[HITLS_HTTP_MAX_HDR_NAME_LEN + HITLS_HTTP_MAX_HDR_VALUE_LEN + 16];
    int n = snprintf(line, sizeof(line), "%s: %s\r\n", name, value);
    if (n <= 0 || (uint32_t)n >= sizeof(line)) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    if (HttpHdrAppend(ctx, line) != BSL_SUCCESS) {
        return BSL_MALLOC_FAIL;
    }
    ctx->reqHdrCount++;
    return BSL_SUCCESS;
}

/* Validate a uint32_t ctrl value (pointer and size); on success returns the
 * value pointer, otherwise NULL with the PARAM error pushed. */
static uint32_t *HttpCtrlU32Param(void *val, uint32_t valLen)
{
    if (val == NULL || valLen != sizeof(uint32_t)) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return NULL;
    }
    return (uint32_t *)val;
}

/* HITLS_HTTP_CTRL_SET_MAX_RESP_LEN / SET_MAX_RESP_HDR_LINES: read a uint32
 * ctrl value into a field. A 0 limit is rejected: it would reject every real
 * response, and failing fast beats silently substituting a default. The
 * dispatcher has already enforced the INIT-state requirement. */
static int32_t HttpCtrlSetU32(void *val, uint32_t valLen, uint32_t *field)
{
    uint32_t *v = HttpCtrlU32Param(val, valLen);
    if (v == NULL) {
        return BSL_HTTP_ERR_PARAM;
    }
    if (*v == 0) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    *field = *v;
    return BSL_SUCCESS;
}

/* HITLS_HTTP_CTRL_SET_MAX_LINE_LEN: resize the dynamic response line buffer.
 * Kept separate from the plain uint32 setters because it allocates. The
 * dispatcher has already enforced the INIT-state requirement. */
static int32_t HttpCtrlSetMaxLineLen(HITLS_HTTP_ReqCtx *ctx, void *val, uint32_t valLen)
{
    uint32_t *v = HttpCtrlU32Param(val, valLen);
    if (v == NULL) {
        return BSL_HTTP_ERR_PARAM;
    }
    if (*v < HITLS_HTTP_MIN_LINE_LEN || *v > HITLS_HTTP_MAX_LINE_LEN) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    /* Resize the dynamic line buffer. The context is in INIT, so the buffer holds
     * no partial line yet and is simply replaced; the field is updated only after
     * a successful allocation. */
    uint8_t *nb = BSL_SAL_Malloc(*v);
    if (nb == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    BSL_SAL_FREE(ctx->lineBuf);
    ctx->lineBuf = nb;
    ctx->maxLineLen = *v;
    return BSL_SUCCESS;
}

/* HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE: set or clear the expected response Content-Type. */
static int32_t HttpCtrlSetExpectedCt(HITLS_HTTP_ReqCtx *ctx, void *val, uint32_t valLen)
{
    /* The command takes a NUL-terminated string; a non-zero length from a caller
     * that did not pass a terminated buffer would be read past its end by strlen. */
    if (valLen != 0) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    const char *ct = (const char *)val;
    char *dup = NULL;
    if (ct != NULL) {
        size_t len = strlen(ct);
        /* The response parser strips the OWS around a Content-Type value, so an
         * expectation with leading or trailing OWS (including an empty or
         * all-OWS value) could never match and would fail every later transfer
         * with BSL_HTTP_ERR_CONTENT_TYPE. */
        bool hasEdgeOws = len == 0 || ct[0] == ' ' || ct[0] == '\t' || ct[len - 1] == ' ' || ct[len - 1] == '\t';
        if (hasEdgeOws || len > HITLS_HTTP_MAX_CONTENT_TYPE_LEN || HttpHasValueCtlChar(ct)) {
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
            return BSL_HTTP_ERR_PARAM;
        }
        dup = HttpStrDup(ct);
        if (dup == NULL) {
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            return BSL_MALLOC_FAIL;
        }
    }
    BSL_SAL_FREE(ctx->expectedCt);
    ctx->expectedCt = dup;
    return BSL_SUCCESS;
}

/* HITLS_HTTP_CTRL_SET_TIMEOUT: set the absolute transfer deadline (UTC seconds). */
static int32_t HttpCtrlSetTimeout(HITLS_HTTP_ReqCtx *ctx, void *val, uint32_t valLen)
{
    uint32_t *seconds = HttpCtrlU32Param(val, valLen);
    if (seconds == NULL) {
        return BSL_HTTP_ERR_PARAM;
    }
    if (*seconds == 0) {
        ctx->deadline = 0;
        return BSL_SUCCESS;
    }
    BSL_TIME now = {0};
    int64_t nowUtc = 0;
    int32_t ret = BSL_SAL_SysTimeGet(&now);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = BSL_SAL_DateToUtcTimeConvert(&now, &nowUtc);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ctx->deadline = nowUtc + (int64_t)*seconds;
    return BSL_SUCCESS;
}

/* True for commands that modify transfer settings. */
static bool HttpIsSetCmd(int32_t cmd)
{
    switch (cmd) {
        case HITLS_HTTP_CTRL_SET_MAX_RESP_LEN:
        case HITLS_HTTP_CTRL_SET_MAX_RESP_HDR_LINES:
        case HITLS_HTTP_CTRL_SET_MAX_LINE_LEN:
        case HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE:
        case HITLS_HTTP_CTRL_SET_TIMEOUT:
            return true;
        default:
            return false;
    }
}

/* HITLS_HTTP_CTRL_GET_*: write a read-only uint32 value into the caller's
 * buffer. Callable at any time. */
static int32_t HttpCtrlGetU32(void *val, uint32_t valLen, uint32_t value)
{
    if (val == NULL || valLen != sizeof(uint32_t)) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    *(uint32_t *)val = value;
    return BSL_SUCCESS;
}

int32_t HITLS_HTTP_ReqCtxCtrl(HITLS_HTTP_ReqCtx *ctx, int32_t cmd, void *val, uint32_t valLen)
{
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    /* SET operations change transfer settings and apply only while the context is
     * in the INIT (configuration) state; GET operations are read-only. */
    if (HttpIsSetCmd(cmd) && ctx->state != HITLS_HTTP_STATE_INIT) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    switch (cmd) {
        case HITLS_HTTP_CTRL_GET_MAX_RESP_LEN:
            return HttpCtrlGetU32(val, valLen, ctx->maxRespLen);
        case HITLS_HTTP_CTRL_GET_MAX_RESP_HDR_LINES:
            return HttpCtrlGetU32(val, valLen, ctx->maxHdrLines);
        case HITLS_HTTP_CTRL_GET_MAX_LINE_LEN:
            return HttpCtrlGetU32(val, valLen, ctx->maxLineLen);
        case HITLS_HTTP_CTRL_GET_RESP_STATUS:
            return HttpCtrlGetU32(val, valLen, ctx->respStatusCode);
        case HITLS_HTTP_CTRL_SET_MAX_RESP_LEN:
            return HttpCtrlSetU32(val, valLen, &ctx->maxRespLen);
        case HITLS_HTTP_CTRL_SET_MAX_RESP_HDR_LINES:
            return HttpCtrlSetU32(val, valLen, &ctx->maxHdrLines);
        case HITLS_HTTP_CTRL_SET_MAX_LINE_LEN:
            return HttpCtrlSetMaxLineLen(ctx, val, valLen);
        case HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE:
            return HttpCtrlSetExpectedCt(ctx, val, valLen);
        case HITLS_HTTP_CTRL_SET_TIMEOUT:
            return HttpCtrlSetTimeout(ctx, val, valLen);
        default:
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
            return BSL_HTTP_ERR_PARAM;
    }
}

/* Append the terminating blank line (end of request headers) to the header
 * memory UIO, once. */
static int32_t HttpTerminateHdr(HITLS_HTTP_ReqCtx *ctx)
{
    if (ctx->hdrTerminated) {
        return BSL_SUCCESS;
    }
    int32_t ret = HttpHdrAppend(ctx, "\r\n");
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    ctx->hdrTerminated = 1;
    return BSL_SUCCESS;
}

/* Write |len| bytes from |data| to the uio, advancing *sent until all bytes
 * are flushed. Returns BSL_SUCCESS, BSL_UIO_IO_BUSY when the uio would block
 * (deadline permitting), or the uio error unchanged. Shared by the
 * request-header and request-body writers. */
static int32_t HttpWriteChunk(HITLS_HTTP_ReqCtx *ctx, const void *data, uint32_t len, uint32_t *sent)
{
    while (*sent < len) {
        /* Hard deadline: fail once the transfer has exceeded its allowed time,
         * even while data is flowing (not only at would-block points). */
        int32_t deadlineRet = HttpCheckDeadline(ctx);
        if (deadlineRet != BSL_SUCCESS) {
            return deadlineRet;
        }
        uint32_t writeLen = 0;
        int32_t ret = BSL_UIO_Write(ctx->uio, (const uint8_t *)data + *sent, len - *sent, &writeLen);
        if (ret == BSL_UIO_IO_BUSY) {
            /* The buffered UIO wrapper reports a full/failed flush as BUSY:
             * the transfer is still in progress, not a hard I/O error. */
            return HttpBusyOrTimeout(ctx);
        }
        if (ret != BSL_SUCCESS) {
            return ret;
        }
        if (writeLen == 0) {
            return HttpBusyOrTimeout(ctx);
        }
        *sent += writeLen;
    }
    return BSL_SUCCESS;
}

static int32_t HttpWriteRequestHeader(HITLS_HTTP_ReqCtx *ctx)
{
    int32_t ret = HttpTerminateHdr(ctx);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    /* The request header is read straight out of the memory UIO (GET_PTR gives
     * a non-consuming view, so a partial write can retry from reqHdrSent). */
    BSL_BufMem *bm = NULL;
    ret = BSL_UIO_Ctrl(ctx->reqHdrMem, BSL_UIO_MEM_GET_PTR, (int32_t)sizeof(BSL_BufMem *), &bm);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    if (bm == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_SAL_ERR_UNKNOWN);
        return BSL_SAL_ERR_UNKNOWN;
    }
    ret = HttpWriteChunk(ctx, bm->data, (uint32_t)bm->length, &ctx->reqHdrSent);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    ctx->state = HITLS_HTTP_STATE_WRITE_REQ;
    return BSL_SUCCESS;
}

static int32_t HttpWriteRequestBody(HITLS_HTTP_ReqCtx *ctx)
{
    int32_t ret = HttpWriteChunk(ctx, ctx->reqBody.data, ctx->reqBody.dataLen, &ctx->reqBodySent);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    ctx->state = HITLS_HTTP_STATE_FLUSH;
    return BSL_SUCCESS;
}

static int32_t HttpFlush(HITLS_HTTP_ReqCtx *ctx)
{
    int32_t ret = BSL_UIO_Ctrl(ctx->uio, BSL_UIO_FLUSH, 0, NULL);
    if (ret == BSL_SUCCESS) {
        /* The write phase may have consumed most of the transfer deadline
         * (partial writes + retries), so check it before starting to read. */
        int32_t deadlineRet = HttpCheckDeadline(ctx);
        if (deadlineRet != BSL_SUCCESS) {
            return deadlineRet;
        }
        ctx->state = HITLS_HTTP_STATE_READ_HDR;
        return BSL_SUCCESS;
    }
    if (ret == BSL_UIO_IO_BUSY) {
        return HttpBusyOrTimeout(ctx);
    }
    return ret;
}

/* Extract one complete line (NUL-terminated, CR/LF stripped) in place at the
 * start of lineBuf. Returns 1 when a line is available, 0 otherwise. The
 * terminator may be overwritten by the NUL, so the byte count through the '\n'
 * is recorded in lineConsumed for HttpDropLine. A line is delimited by '\n';
 * a preceding '\r' is stripped, while a bare '\n' (without a preceding '\r')
 * is accepted as a tolerant parse of a non-CRLF terminator. */
static int32_t HttpExtractLine(HITLS_HTTP_ReqCtx *ctx, uint32_t *lineLen)
{
    uint32_t idx = 0;
    while (idx < ctx->lineBufLen && ctx->lineBuf[idx] != '\n') {
        idx++;
    }
    if (idx == ctx->lineBufLen) {
        return 0;
    }
    uint32_t lineEnd = idx;
    if (lineEnd > 0 && ctx->lineBuf[lineEnd - 1] == '\r') {
        lineEnd--;
    }
    ctx->lineBuf[lineEnd] = '\0';
    ctx->lineConsumed = idx + 1;
    *lineLen = lineEnd;
    return 1;
}

/* Reject NUL and control characters in a status/header line before any
 * C-string parsing. RFC 9110 Section 5.5 restricts field values to field-vchar
 * (VCHAR / obs-text) plus SP/HTAB; NUL and the remaining CTLs are not allowed.
 * Without this check, strchr()/strlen() truncate at NUL and the line can be
 * silently dropped or a field value (notably Content-Length/Content-Type) can
 * be truncated, contradicting RFC 9112 Section 6.3's requirement to treat an
 * invalid Content-Length as an unrecoverable error. HTAB is valid in field
 * values and in the reason-phrase, so it is allowed here. */
static bool HttpLineHasInvalidChar(const HITLS_HTTP_ReqCtx *ctx, uint32_t len)
{
    for (uint32_t i = 0; i < len; i++) {
        unsigned char c = ctx->lineBuf[i];
        if ((c < 0x20 && c != '\t') || c == 0x7f) {
            return true;
        }
    }
    return false;
}

/* Drop the line at the start of lineBuf (counted through its '\n'). */
static void HttpDropLine(HITLS_HTTP_ReqCtx *ctx)
{
    uint32_t consumed = ctx->lineConsumed;
    if (consumed > ctx->lineBufLen) {
        consumed = ctx->lineBufLen;
    }
    uint32_t remain = ctx->lineBufLen - consumed;
    if (remain > 0) {
        (void)memmove(ctx->lineBuf, ctx->lineBuf + consumed, remain);
    }
    ctx->lineBufLen = remain;
    ctx->lineConsumed = 0;
}

/* End of response headers (blank line received): an expected Content-Type that
 * never arrived is a mismatch; a declared body beyond the cap is rejected.
 * Transitions the state machine to READ_BODY. */
static int32_t HttpEndResponseHeader(HITLS_HTTP_ReqCtx *ctx)
{
    if (ctx->expectedCt != NULL && ctx->respCt == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_CONTENT_TYPE);
        return BSL_HTTP_ERR_CONTENT_TYPE;
    }
    if (ctx->hasContentLength && ctx->respContentLength > ctx->maxRespLen) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_TOO_LARGE);
        return BSL_HTTP_ERR_RESP_TOO_LARGE;
    }
    ctx->state = HITLS_HTTP_STATE_READ_BODY;
    return BSL_SUCCESS;
}

/* Process a parsed response header (non-status, non-blank line). Only
 * Content-Type and Content-Length frame/validate the body; Transfer-Encoding is
 * rejected because this client only supports identity framing (RFC 7230 §3.3.3);
 * all other headers are ignored. */
static int32_t HttpProcessResponseHeaderLine(HITLS_HTTP_ReqCtx *ctx, const char *name, const char *value)
{
    if (BSL_SAL_StrcaseCmp(name, "Transfer-Encoding") == 0) {
        /* This client only supports identity framing with an optional
         * Content-Length (RFC 7230 §3.3.3). A chunked or any other transfer
         * coding would make the accumulated body not the raw payload the
         * caller expects - reject explicitly. */
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_PARSE);
        return BSL_HTTP_ERR_RESP_PARSE;
    }
    if (BSL_SAL_StrcaseCmp(name, "Content-Type") == 0) {
        if (*value == '\0') {
            /* RFC 9110 Section 8.3 requires a non-empty media type; an empty
             * Content-Type cannot satisfy the expected-type check and must not
             * be treated as a valid header. */
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_PARSE);
            return BSL_HTTP_ERR_RESP_PARSE;
        }
        if (ctx->expectedCt != NULL && !HttpMediaTypeMatch(value, ctx->expectedCt)) {
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_CONTENT_TYPE);
            return BSL_HTTP_ERR_CONTENT_TYPE;
        }
        /* Content-Type is a single-value field (not a comma-separated list,
         * RFC 7230 Sections 3.2.2/3.3.1), so a repeated header with a
         * different value is a malformed response: reject, like the repeated
         * Content-Length consistency check below. An identical repeat is
         * tolerated. */
        if (ctx->respCt != NULL && BSL_SAL_StrcaseCmp(ctx->respCt, value) != 0) {
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_PARSE);
            return BSL_HTTP_ERR_RESP_PARSE;
        }
        char *dup = HttpStrDup(value);
        if (dup == NULL) {
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            return BSL_MALLOC_FAIL;
        }
        BSL_SAL_FREE(ctx->respCt);
        ctx->respCt = dup;
    } else if (BSL_SAL_StrcaseCmp(name, "Content-Length") == 0) {
        uint32_t len = 0;
        if (HttpParseDecimal(value, &len) != BSL_SUCCESS) {
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_PARSE);
            return BSL_HTTP_ERR_RESP_PARSE;
        }
        /* RFC 7230 Section 3.3.3: a repeated Content-Length must repeat the
         * same value, otherwise the body framing is ambiguous - reject. */
        if (ctx->hasContentLength && ctx->respContentLength != len) {
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_PARSE);
            return BSL_HTTP_ERR_RESP_PARSE;
        }
        ctx->respContentLength = len;
        ctx->hasContentLength = 1;
    }
    return BSL_SUCCESS;
}

static int32_t HttpProcessHeaderLine(HITLS_HTTP_ReqCtx *ctx)
{
    char *line = (char *)ctx->lineBuf;
    if (ctx->firstHdrLine) {
        if (HttpParseStatusLine(line, &ctx->respStatusCode) != BSL_SUCCESS) {
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_PARSE);
            return BSL_HTTP_ERR_RESP_PARSE;
        }
        /* Only a 200 OK response carries the expected body. Any other status
         * (3xx redirect, 4xx/5xx error) means the server did not produce an
         * OCSP response, so the transfer stops here - the error body is not
         * read (the connection is closed by HTTP/1.0 anyway). */
        if (ctx->respStatusCode != HITLS_HTTP_STATUS_OK) {
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_STATUS);
            return BSL_HTTP_ERR_RESP_STATUS;
        }
        ctx->firstHdrLine = 0;
        return BSL_SUCCESS;
    }
    if (*line == '\0') {
        return HttpEndResponseHeader(ctx);
    }
    ctx->hdrLineCount++;
    /* Header lines past the configured bound are rejected. */
    if (ctx->hdrLineCount > ctx->maxHdrLines) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_HDR_LINES);
        return BSL_HTTP_ERR_RESP_HDR_LINES;
    }
    const char *name = NULL;
    const char *value = NULL;
    int32_t parseRet = HttpParseHeaderLine(line, &name, &value);
    if (parseRet == HITLS_HTTP_HEADER_PARSE_IGNORE) {
        /* Such lines are dropped without processing them. */
        return BSL_SUCCESS;
    }
    if (parseRet != HITLS_HTTP_HEADER_PARSE_OK) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_PARSE);
        return BSL_HTTP_ERR_RESP_PARSE;
    }
    return HttpProcessResponseHeaderLine(ctx, name, value);
}

/* Append |take| bytes into the response body memory UIO, bounded by maxRespLen.
 * A body that exceeds the cap is rejected (a close-delimited body may be probed
 * for EOF first by the caller). */
static int32_t HttpAppendRespBody(HITLS_HTTP_ReqCtx *ctx, const uint8_t *data, uint32_t take)
{
    if ((uint64_t)ctx->respBodyLen + take > ctx->maxRespLen) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_TOO_LARGE);
        return BSL_HTTP_ERR_RESP_TOO_LARGE;
    }
    uint32_t written = 0;
    if (BSL_UIO_Write(ctx->respMem, data, take, &written) != BSL_SUCCESS || written != take) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    ctx->respBodyLen += take;
    return BSL_SUCCESS;
}

/* Move bytes left over from response header reading into the response body (a
 * chunk read past the end of the headers already belongs to the body). There is
 * at most one such batch - header reads finish at the end-of-headers transition
 * - so the caller invokes this exactly once, right after dropping the blank
 * line. Body bytes that exceed the declared Content-Length are a framing error
 * (RFC 9112 6.3): the server sent more body than it announced, so the response
 * is rejected. Returns BSL_SUCCESS or an error. */
static int32_t HttpAppendLineBufBody(HITLS_HTTP_ReqCtx *ctx)
{
    uint32_t take = ctx->lineBufLen;
    if (take == 0) {
        return BSL_SUCCESS;
    }
    if (ctx->hasContentLength && (uint64_t)ctx->respBodyLen + take > ctx->respContentLength) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_PARSE);
        return BSL_HTTP_ERR_RESP_PARSE;
    }
    int32_t appRet = HttpAppendRespBody(ctx, (const uint8_t *)ctx->lineBuf, take);
    if (appRet != BSL_SUCCESS) {
        return appRet;
    }
    ctx->lineBufLen -= take;
    if (ctx->lineBufLen > 0) {
        (void)memmove(ctx->lineBuf, ctx->lineBuf + take, ctx->lineBufLen);
    }
    return BSL_SUCCESS;
}

/* Read up to |want| bytes from the uio into |buf|. Returns BSL_SUCCESS with
 * *readLen > 0 on data, BSL_UIO_IO_BUSY when the uio would block (deadline
 * permitting), and otherwise the uio result unchanged: BSL_UIO_IO_EOF at end
 * of stream (the caller decides whether EOF is legal) or a hard uio error.
 * Shared by the header and body readers. */
static int32_t HttpReadChunk(HITLS_HTTP_ReqCtx *ctx, uint8_t *buf, uint32_t want, uint32_t *readLen)
{
    /* Hard deadline: fail once the transfer has exceeded its allowed time. */
    int32_t deadlineRet = HttpCheckDeadline(ctx);
    if (deadlineRet != BSL_SUCCESS) {
        return deadlineRet;
    }
    int32_t ret = BSL_UIO_Read(ctx->uio, buf, want, readLen);
    if (ret == BSL_UIO_IO_BUSY) {
        return HttpBusyOrTimeout(ctx);
    }
    if (ret != BSL_SUCCESS) {
        /* EOF and hard uio errors are passed through unchanged. */
        return ret;
    }
    if (*readLen == 0) {
        return HttpBusyOrTimeout(ctx);
    }
    return BSL_SUCCESS;
}

static int32_t HttpReadResponseHeader(HITLS_HTTP_ReqCtx *ctx)
{
    for (;;) {
        uint32_t lineLen = 0;
        if (HttpExtractLine(ctx, &lineLen) == 1) {
            if (HttpLineHasInvalidChar(ctx, lineLen)) {
                BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_PARSE);
                return BSL_HTTP_ERR_RESP_PARSE;
            }
            int32_t r = HttpProcessHeaderLine(ctx);
            if (r != BSL_SUCCESS) {
                return r;
            }
            HttpDropLine(ctx);
            if (ctx->state != HITLS_HTTP_STATE_READ_HDR) {
                /* End of headers: bytes read past the blank line belong to the
                 * body. This transition happens exactly once per transfer. */
                int32_t leftoverRet = HttpAppendLineBufBody(ctx);
                if (leftoverRet != BSL_SUCCESS) {
                    return leftoverRet;
                }
                return BSL_SUCCESS;
            }
            continue;
        }
        uint8_t chunk[HITLS_HTTP_READ_CHUNK];
        uint32_t readLen = 0;
        /* Cap the read at the space left in the line buffer so a line that ends
         * exactly at the limit (e.g. maxLineLen bytes incl. the terminator) is
         * accepted instead of being rejected by the chunk size alone. */
        uint32_t room = ctx->maxLineLen - ctx->lineBufLen;
        uint32_t want = (room < HITLS_HTTP_READ_CHUNK) ? room : HITLS_HTTP_READ_CHUNK;
        if (want == 0) {
            /* The buffer is full without a terminator: the line exceeds the limit. */
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_LINE_TOO_LONG);
            return BSL_HTTP_ERR_RESP_LINE_TOO_LONG;
        }
        int32_t ret = HttpReadChunk(ctx, chunk, want, &readLen);
        if (ret == BSL_UIO_IO_EOF) {
            /* The peer closed the connection before the status line / headers
             * were complete: report the uio EOF unchanged. */
            return BSL_UIO_IO_EOF;
        }
        if (ret != BSL_SUCCESS) {
            return ret;
        }
        (void)memcpy(ctx->lineBuf + ctx->lineBufLen, chunk, readLen);
        ctx->lineBufLen += readLen;
    }
}

/* The body is at the maxRespLen cap and close-delimited (a Content-Length body
 * completes at or below the cap): probe for EOF so a body of exactly maxRespLen
 * is accepted. Returns PROGRESS (state DONE) on EOF, an error, or in-progress. */
static int32_t HttpProbeRespBodyEof(HITLS_HTTP_ReqCtx *ctx)
{
    /* Hard deadline: fail once the transfer has exceeded its allowed time. */
    int32_t deadlineRet = HttpCheckDeadline(ctx);
    if (deadlineRet != BSL_SUCCESS) {
        return deadlineRet;
    }
    uint8_t probe;
    uint32_t probeLen = 0;
    int32_t ret = BSL_UIO_Read(ctx->uio, &probe, 1, &probeLen);
    if (ret == BSL_UIO_IO_EOF) {
        ctx->state = HITLS_HTTP_STATE_DONE;
        return BSL_SUCCESS;
    }
    if (ret == BSL_UIO_IO_BUSY) {
        return HttpBusyOrTimeout(ctx);
    }
    if (ret == BSL_SUCCESS) {
        if (probeLen > 0) {
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_RESP_TOO_LARGE);
            return BSL_HTTP_ERR_RESP_TOO_LARGE;
        }
        return HttpBusyOrTimeout(ctx);
    }
    return ret;
}

static int32_t HttpReadResponseBody(HITLS_HTTP_ReqCtx *ctx)
{
    for (;;) {
        if (ctx->hasContentLength && ctx->respBodyLen >= ctx->respContentLength) {
            ctx->state = HITLS_HTTP_STATE_DONE;
            return BSL_SUCCESS;
        }
        uint32_t want = ctx->maxRespLen - ctx->respBodyLen;
        if (ctx->hasContentLength && want > ctx->respContentLength - ctx->respBodyLen) {
            want = ctx->respContentLength - ctx->respBodyLen;
        }
        if (want > HITLS_HTTP_READ_CHUNK) {
            want = HITLS_HTTP_READ_CHUNK;
        }
        if (want == 0) {
            return HttpProbeRespBodyEof(ctx);
        }
        uint8_t chunk[HITLS_HTTP_READ_CHUNK];
        uint32_t readLen = 0;
        int32_t ret = HttpReadChunk(ctx, chunk, want, &readLen);
        if (ret == BSL_UIO_IO_EOF) {
            if (ctx->hasContentLength && ctx->respBodyLen < ctx->respContentLength) {
                /* The peer closed before the declared body was complete. */
                return BSL_UIO_IO_EOF;
            }
            ctx->state = HITLS_HTTP_STATE_DONE;
            return BSL_SUCCESS;
        }
        if (ret != BSL_SUCCESS) {
            return ret;
        }
        int32_t appRet = HttpAppendRespBody(ctx, chunk, readLen);
        if (appRet != BSL_SUCCESS) {
            return appRet;
        }
    }
}

/* Run the handler for the current state. A handler returns BSL_SUCCESS when it
 * advanced the state machine to a new phase (completion is detected by the
 * driver via state == DONE), BSL_UIO_IO_BUSY when it is blocked on I/O, or the
 * uio/parse error unchanged. */
static int32_t HttpRunState(HITLS_HTTP_ReqCtx *ctx)
{
    switch (ctx->state) {
        case HITLS_HTTP_STATE_INIT:
            /* Leave the configuration phase and start the transfer: headers and
             * transfer settings can no longer be changed. */
            ctx->state = HITLS_HTTP_STATE_WRITE_HDR;
            return HttpWriteRequestHeader(ctx);
        case HITLS_HTTP_STATE_WRITE_HDR:
            return HttpWriteRequestHeader(ctx);
        case HITLS_HTTP_STATE_WRITE_REQ:
            return HttpWriteRequestBody(ctx);
        case HITLS_HTTP_STATE_FLUSH:
            return HttpFlush(ctx);
        case HITLS_HTTP_STATE_READ_HDR:
            return HttpReadResponseHeader(ctx);
        case HITLS_HTTP_STATE_READ_BODY:
            return HttpReadResponseBody(ctx);
        case HITLS_HTTP_STATE_DONE:
            /* Terminal state: the driver detects completion via state == DONE. */
            return BSL_SUCCESS;
        default:
            /* Only reachable on an internal invariant violation (state is always
             * one of the enum values above), not a caller parameter error. */
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_STATE);
            return BSL_HTTP_ERR_STATE;
    }
}

int32_t HITLS_HTTP_ReqCtxExchange(HITLS_HTTP_ReqCtx *ctx, const uint8_t **respBody, uint32_t *respLen)
{
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    if (respBody == NULL || *respBody != NULL) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    if (respLen == NULL || *respLen != 0) {
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_PARAM);
        return BSL_HTTP_ERR_PARAM;
    }
    if (ctx->state == HITLS_HTTP_STATE_ERROR) {
        /* The error was pushed at the first failure; return it unchanged. */
        return ctx->errCode;
    }
    if (ctx->method == HITLS_HTTP_METHOD_POST && !ctx->reqSet) {
        /* A POST body must be configured with SetReq before the transfer; this
         * is a usage/state error, distinct from an invalid argument. */
        BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_REQ_NOT_SET);
        return BSL_HTTP_ERR_REQ_NOT_SET;
    }

    for (;;) {
        HITLS_HTTP_State prevState = ctx->state;
        int32_t r = HttpRunState(ctx);
        if (r == BSL_UIO_IO_BUSY) {
            /* Would-block (EAGAIN convention): no progress was made, the caller
             * must poll again. Not an error. */
            return r;
        }
        if (r != BSL_SUCCESS) {
            ctx->errCode = r;
            ctx->state = HITLS_HTTP_STATE_ERROR;
            return r;
        }
        if (ctx->state == HITLS_HTTP_STATE_DONE) {
            uint32_t bodyLen = 0;
            const uint8_t *body = HttpGetRespBody(ctx, &bodyLen);
            *respBody = body;
            *respLen = bodyLen;
            return BSL_SUCCESS;
        }
        if (ctx->state == prevState) {
            /* A handler returned success without advancing the state machine: an
             * internal contract violation, reported as an error instead of a
             * busy loop. */
            BSL_ERR_PUSH_ERROR(BSL_HTTP_ERR_STATE);
            ctx->errCode = BSL_HTTP_ERR_STATE;
            ctx->state = HITLS_HTTP_STATE_ERROR;
            return BSL_HTTP_ERR_STATE;
        }
        continue;
    }
}

#endif /* HITLS_BSL_HTTP */
