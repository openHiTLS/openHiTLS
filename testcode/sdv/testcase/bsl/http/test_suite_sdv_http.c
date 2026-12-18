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

/* BEGIN_HEADER */

#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>
#include "bsl_sal.h"
#include "bsl_errno.h"
#include "bsl_uio.h"
#include "bsl_http.h"
#include "bsl_http_internal.h"
#include "http_test_stub.h"
#include "stub_utils.h"
STUB_DEFINE_RET2(void *, BSL_SAL_Calloc, uint32_t, uint32_t);
static uint32_t g_callocFailNext;
static void *STUB_BSL_SAL_Calloc(uint32_t num, uint32_t size)
{
    if (g_callocFailNext > 0) {
        g_callocFailNext--;
        return NULL;
    }
    return get_real_BSL_SAL_Calloc()(num, size);
}

/* END_HEADER */

static const char RESP_OK[] = "HTTP/1.0 200 OK\r\n"
                              "Content-Type: application/ocsp-response\r\n"
                              "Content-Length: 5\r\n"
                              "\r\n"
                              "12345";

static const char RESP_MALFORMED[] = "INVALID 200 OK\r\n"
                                     "Content-Length: 5\r\n"
                                     "\r\n"
                                     "12345";

/* RFC 7230 §3.2.4 obs-fold: a continuation header line starting with SP/HTAB. */
static const char RESP_OBSFOLD[] = "HTTP/1.0 200 OK\r\n"
                                   "Content-Type: application/ocsp-response\r\n"
                                   "  Content-Length: 5\r\n"
                                   "\r\n"
                                   "12345";

static const char RESP_TE_IDENTITY[] = "HTTP/1.1 200 OK\r\n"
                                       "Transfer-Encoding: identity\r\n"
                                       "Content-Length: 5\r\n"
                                       "\r\n"
                                       "12345";

/* Drive Exchange until completion/error; return the final ret, out params and the
 * number of would-block (BSL_UIO_IO_BUSY) returns. */
static int32_t HttpTestDrive(HITLS_HTTP_ReqCtx *ctx, const uint8_t **body, uint32_t *len, uint32_t *progressCount)
{
    uint32_t count = 0;
    for (;;) {
        const uint8_t *b = NULL;
        uint32_t l = 0;
        int32_t ret = HITLS_HTTP_ReqCtxExchange(ctx, &b, &l);
        if (ret == BSL_UIO_IO_BUSY) {
            count++;
            continue;
        }
        if (body != NULL) {
            *body = b;
        }
        if (len != NULL) {
            *len = l;
        }
        if (progressCount != NULL) {
            *progressCount = count;
        }
        return ret;
    }
}

/**
 * @test  SDV_BSL_HTTP_CTX_TC004
 * @title  ReqCtxNew with memory allocation failure
 * @precon  nan
 * @brief
 *    1. Create a stub uio.
 *    2. Make the first BSL_SAL_Calloc fail.
 *    3. Call HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp").
 * @expect
 *    1. The uio is created successfully.
 *    2. The first allocation fails.
 *    3. Return NULL.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CTX_TC004(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    STUB_REPLACE(BSL_SAL_Calloc, STUB_BSL_SAL_Calloc);
    g_callocFailNext = 1;
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    STUB_RESTORE(BSL_SAL_Calloc);
    ASSERT_TRUE(ctx == NULL);
    BSL_UIO_Free(uio);
EXIT:
    STUB_RESTORE(BSL_SAL_Calloc);
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_CTX_TC007
 * @title  SetReq with ctx NULL
 * @precon  nan
 * @brief
 *    1. Call HITLS_HTTP_ReqCtxSetReq(NULL, "application/ocsp-request", data, 100).
 * @expect
 *    1. Return a non-zero parameter error.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CTX_TC007(void)
{
    uint8_t der[100];
    (void)memset(der, 0xAB, sizeof(der));
    int32_t ret = HITLS_HTTP_ReqCtxSetReq(NULL, "application/ocsp-request", der, sizeof(der));
    ASSERT_NE(ret, BSL_SUCCESS);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_CTX_TC008
 * @title  SetReq with contentType NULL
 * @precon  nan
 * @brief
 *    1. Create a context.
 *    2. Call HITLS_HTTP_ReqCtxSetReq(ctx, NULL, data, 100).
 * @expect
 *    1. The context is created successfully.
 *    2. Return a non-zero parameter error.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CTX_TC008(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    uint8_t der[100];
    (void)memset(der, 0xAB, sizeof(der));
    int32_t ret = HITLS_HTTP_ReqCtxSetReq(ctx, NULL, der, sizeof(der));
    ASSERT_NE(ret, BSL_SUCCESS);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_CTX_TC025
 * @title  ReqCtxFree main path
 * @precon  nan
 * @brief
 *    1. Create a context and set a request body.
 *    2. Free the context.
 *    3. Verify that the uio remains usable.
 * @expect
 *    1. The context is created and configured successfully.
 *    2. No crash and all internal buffers are released.
 *    3. The uio can still be written to.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CTX_TC025(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    uint8_t der[16];
    (void)memset(der, 0xCD, sizeof(der));
    (void)HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", der, sizeof(der));
    HITLS_HTTP_ReqCtxFree(ctx);
    uint32_t writeLen = 0;
    int32_t ret = BSL_UIO_Write(uio, "x", 1, &writeLen);
    ASSERT_EQ(ret, BSL_SUCCESS);
    ASSERT_EQ(writeLen, 1);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_CTX_TC026
 * @title  ReqCtxFree with ctx NULL
 * @precon  nan
 * @brief
 *    1. Call HITLS_HTTP_ReqCtxFree(NULL).
 * @expect
 *    1. No operation and no crash.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CTX_TC026(void)
{
    HITLS_HTTP_ReqCtxFree(NULL);
    ASSERT_TRUE(true);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_CTRL_TC006
 * @title  AddHeader("Host") appends the Host header, order-independent with SetReq
 * @precon  nan
 * @brief
 *    1. Create a context without a host (no Host header by default).
 *    2. Add the "Host" header as "ocsp.example.com" and build the request with SetReq.
 *    3. Add a second Host header after SetReq (still before the transfer starts).
 * @expect
 *    1. The context is created with no Host header.
 *    2. The call returns 0 and the request header carries "Host: ocsp.example.com".
 *    3. The call returns 0 (order-independent) and a second Host header is appended.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CTRL_TC006(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    uint32_t hdrLen = 0;
    const char *hdr = (const char *)HttpTestGetReqHdr(ctx, &hdrLen);
    ASSERT_TRUE(hdr != NULL);
    ASSERT_TRUE(!HttpTestHdrContains(hdr, hdrLen, "Host:"));
    int32_t ret = HITLS_HTTP_ReqCtxAddHeader(ctx, "Host", "ocsp.example.com");
    ASSERT_EQ(ret, BSL_SUCCESS);
    ret = HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0);
    ASSERT_EQ(ret, BSL_SUCCESS);
    hdr = (const char *)HttpTestGetReqHdr(ctx, &hdrLen);
    ASSERT_TRUE(hdr != NULL);
    ASSERT_TRUE(HttpTestHdrContains(hdr, hdrLen, "Host: ocsp.example.com\r\n"));
    ret = HITLS_HTTP_ReqCtxAddHeader(ctx, "Host", "other.example.com");
    ASSERT_EQ(ret, BSL_SUCCESS);
    hdr = (const char *)HttpTestGetReqHdr(ctx, &hdrLen);
    ASSERT_TRUE(hdr != NULL);
    ASSERT_TRUE(HttpTestHdrContains(hdr, hdrLen, "Host: other.example.com\r\n"));
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_PARSE_TC001
 * @title  HttpParseDecimal ignores a stale errno
 * @precon  nan
 * @brief
 *    1. Pre-set errno to ERANGE (as if a previous call overflowed).
 *    2. Parse a valid decimal, then a value that overflows uint32.
 * @expect
 *    1. The valid value parses and errno is restored afterwards.
 *    2. A genuine overflow is still rejected.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_PARSE_TC001(void)
{
    uint32_t len = 0;
    errno = ERANGE;
    ASSERT_EQ(HttpParseDecimal("100", &len), BSL_SUCCESS);
    ASSERT_EQ(len, 100);
    ASSERT_EQ(errno, ERANGE); /* restored to the caller's value */
    errno = 0;
    ASSERT_NE(HttpParseDecimal("4294967296", &len), BSL_SUCCESS);
    errno = 0;
    ASSERT_EQ(HttpParseDecimal("12345", &len), BSL_SUCCESS);
    ASSERT_EQ(len, 12345);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_PARSE_TC003
 * @title  HttpParseHeaderLine rejects an empty field name
 * @precon  nan
 * @brief
 *    1. Parse a line starting with a colon and a normal header line.
 * @expect
 *    1. ": value" is ignored (empty field name, RFC 7230); a normal line parses
 *       with its name and value.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_PARSE_TC003(void)
{
    char line1[] = ": value";
    const char *name = NULL;
    const char *value = NULL;
    ASSERT_EQ(HttpParseHeaderLine(line1, &name, &value), HITLS_HTTP_HEADER_PARSE_IGNORE);
    char line2[] = "X-Test: ok";
    ASSERT_EQ(HttpParseHeaderLine(line2, &name, &value), HITLS_HTTP_HEADER_PARSE_OK);
    ASSERT_TRUE(strcmp(name, "X-Test") == 0);
    ASSERT_TRUE(strcmp(value, "ok") == 0);
    char line3[] = ":";
    ASSERT_EQ(HttpParseHeaderLine(line3, &name, &value), HITLS_HTTP_HEADER_PARSE_IGNORE);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_EXCHANGE_TC015
 * @title  Transfer-Encoding is rejected
 * @precon  nan
 * @brief
 *    1. Create a context and set a request body.
 *    2. Drive Exchange against a response with Transfer-Encoding: identity.
 * @expect
 *    1. The request is configured successfully.
 *    2. Exchange returns BSL_HTTP_ERR_RESP_PARSE: this client only supports
 *       identity framing, so any Transfer-Encoding is rejected explicitly.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_EXCHANGE_TC015(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    int32_t ret = HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0);
    ASSERT_EQ(ret, BSL_SUCCESS);
    HttpTestSetResponse(RESP_TE_IDENTITY);
    const uint8_t *body = NULL;
    uint32_t len = 0;
    ret = HttpTestDrive(ctx, &body, &len, NULL);
    ASSERT_EQ(ret, BSL_HTTP_ERR_RESP_PARSE);
    ASSERT_TRUE(body == NULL);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_EXCHANGE_TC012
 * @title  Exchange out params return the response body on success
 * @precon  nan
 * @brief
 *    1. Create a context, set a request body and drive Exchange to completion.
 *    2. Validate the out parameters.
 * @expect
 *    1. Exchange returns BSL_SUCCESS.
 *    2. The out body contains the response bytes and the length matches.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_EXCHANGE_TC012(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    int32_t ret = HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0);
    ASSERT_EQ(ret, BSL_SUCCESS);
    HttpTestSetResponse(RESP_OK);
    const uint8_t *body = NULL;
    uint32_t len = 0;
    ret = HttpTestDrive(ctx, &body, &len, NULL);
    ASSERT_EQ(ret, BSL_SUCCESS);
    ASSERT_EQ(len, 5);
    ASSERT_TRUE(body != NULL && memcmp(body, "12345", 5) == 0);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_EXCHANGE_TC030
 * @title  Transfer deadline bounds a close-delimited response that never EOFs
 * @precon  nan
 * @brief
 *    1. Create a context, set a 1-second transfer deadline and a request body.
 *    2. Drive Exchange against a no-Content-Length response that sends some body bytes
 *       but never closes the connection (no EOF).
 * @expect
 *    1. The request and the timeout are configured successfully.
 *    2. Exchange returns BSL_HTTP_ERR_TIMEOUT once the deadline passes (the body can
 *       only end at connection close, which never happens).
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_EXCHANGE_TC030(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0), BSL_SUCCESS);
    uint32_t timeout = 1;
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_TIMEOUT, &timeout, sizeof(timeout)), BSL_SUCCESS);
    /* No Content-Length and the stub never returns EOF (g_httpEof is 0). */
    HttpTestSetResponse("HTTP/1.0 200 OK\r\n\r\nabc");
    int32_t ret = HttpTestDrive(ctx, NULL, NULL, NULL);
    ASSERT_EQ(ret, BSL_HTTP_ERR_TIMEOUT);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/* Response fixtures for parsing-spec cases. */
/**
 * @test  SDV_BSL_HTTP_EXCHANGE_TC023
 * @title  A hard error is latched in a terminal state
 * @precon  nan
 * @brief
 *    1. Drive Exchange against a malformed response until it fails.
 *    2. Call Exchange again with the same context.
 * @expect
 *    1. The first call returns BSL_HTTP_ERR_RESP_PARSE and the state becomes ERROR.
 *    2. The second call returns the same code without re-running the failing handler.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_EXCHANGE_TC023(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponse(RESP_MALFORMED);
    int32_t ret = HttpTestDrive(ctx, NULL, NULL, NULL);
    ASSERT_EQ(ret, BSL_HTTP_ERR_RESP_PARSE);
    ASSERT_EQ(ctx->state, HITLS_HTTP_STATE_ERROR);
    const uint8_t *body = NULL;
    uint32_t len = 0;
    ret = HITLS_HTTP_ReqCtxExchange(ctx, &body, &len);
    ASSERT_EQ(ret, BSL_HTTP_ERR_RESP_PARSE);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_EXCHANGE_OBSFOLD_TC023A
 * @title  Exchange rejects an obs-fold continuation header line.
 * @precon  nan
 * @brief
 *   1. Drive Exchange against a response whose header contains an obs-fold
 *      line (leading SP/HTAB, RFC 7230 §3.2.4).
 * @expect
 *   1. The transfer fails with BSL_HTTP_ERR_RESP_PARSE.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_EXCHANGE_OBSFOLD_TC023A(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponse(RESP_OBSFOLD);
    int32_t ret = HttpTestDrive(ctx, NULL, NULL, NULL);
    ASSERT_EQ(ret, BSL_HTTP_ERR_RESP_PARSE);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/* Appended US-HTTP cases and their transport controls. */

#include <stdio.h>
#include "bsl_err.h"
#include "uio_abstraction.h"
#include "crypto_test_util.h"

STUB_DEFINE_RET1(void *, BSL_SAL_Malloc, uint32_t);
STUB_DEFINE_RET1(int32_t, BSL_SAL_SysTimeGet, BSL_TIME *);
STUB_DEFINE_RET2(int32_t, BSL_SAL_DateToUtcTimeConvert, const BSL_TIME *, int64_t *);

// 200: OK status; 5: declared HELLO body length, in bytes.
#define HTTP_DESIGN_RESPONSE "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nHELLO"

static uint32_t g_httpWriteCalls;
static uint32_t g_httpReadCalls;
static uint32_t g_httpFlushCalls;
static uint32_t g_httpWriteBusyAt;
static uint32_t g_httpFlushBusyAt;
static uint32_t g_httpWriteFailAt;
static uint32_t g_httpReadFailAt;

static void HttpAppendReset(void)
{
    HttpTestReset();
    g_httpWriteCalls = 0;
    g_httpReadCalls = 0;
    g_httpFlushCalls = 0;
    g_httpWriteBusyAt = 0;
    g_httpFlushBusyAt = 0;
    g_httpWriteFailAt = 0;
    g_httpReadFailAt = 0;
}

static int32_t HttpAppendWrite(BSL_UIO *uio, const void *buf, uint32_t len, uint32_t *writeLen)
{
    *writeLen = 0;
    g_httpWriteCalls++;
    if (g_httpWriteCalls == g_httpWriteFailAt) {
        return BSL_UIO_IO_EXCEPTION;
    }
    if (g_httpWriteCalls == g_httpWriteBusyAt) {
        return BSL_UIO_IO_BUSY;
    }
    return HttpTestStubWrite(uio, buf, len, writeLen);
}

static int32_t HttpAppendRead(BSL_UIO *uio, void *buf, uint32_t len, uint32_t *readLen)
{
    *readLen = 0;
    g_httpReadCalls++;
    if (g_httpReadCalls == g_httpReadFailAt) {
        return BSL_UIO_IO_EXCEPTION;
    }
    return HttpTestStubRead(uio, buf, len, readLen);
}

static int32_t HttpAppendCtrl(BSL_UIO *uio, int32_t cmd, int32_t larg, void *parg)
{
    if (cmd == BSL_UIO_FLUSH) {
        g_httpFlushCalls++;
        if (g_httpFlushCalls == g_httpFlushBusyAt) {
            return BSL_UIO_IO_BUSY;
        }
    }
    return HttpTestStubCtrl(uio, cmd, larg, parg);
}

static BSL_UIO *HttpAppendNewUio(void)
{
    BSL_UIO_Method method = {0};
    BSL_UIO *uio = NULL;

    method.uioType = BSL_UIO_TCP;
    method.uioWrite = HttpAppendWrite;
    method.uioRead = HttpAppendRead;
    method.uioCtrl = HttpAppendCtrl;
    uio = BSL_UIO_New(&method);
    if (uio != NULL) {
        BSL_UIO_SetInit(uio, true);
    }
    return uio;
}

static int64_t g_httpTestUtc;

static int32_t HttpTestSysTime(BSL_TIME *time)
{
    return BSL_SAL_UtcTimeToDateConvert(g_httpTestUtc, time);
}

static int32_t HttpFailSysTime(BSL_TIME *time)
{
    (void)time;
    return BSL_SAL_TIME_SYS_ERROR;
}

static int32_t HttpFailDateToUtc(const BSL_TIME *time, int64_t *utc)
{
    (void)time;
    (void)utc;
    return BSL_INTERNAL_EXCEPTION;
}

/**
 * @test SDV_BSL_HTTP_CTX_CREATE_TC001
 * @brief An HTTP request context provides default limits and a request line.
 * @expect The defaults are 102400 body bytes, 256 header lines and 4096 bytes per line.
 *         The request line uses HTTP/1.0 POST and there is no Host header.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CTX_CREATE_TC001(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    uint32_t value = 0, hdrLen = 0;
    const uint8_t *hdr = NULL;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_MAX_RESP_LEN, &value, sizeof(value)), BSL_SUCCESS);
    ASSERT_EQ(value, HITLS_HTTP_DEFAULT_MAX_RESP_LEN);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_MAX_RESP_HDR_LINES, &value, sizeof(value)), BSL_SUCCESS);
    ASSERT_EQ(value, HITLS_HTTP_DEFAULT_MAX_RESP_HDR_LINES);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_MAX_LINE_LEN, &value, sizeof(value)), BSL_SUCCESS);
    ASSERT_EQ(value, HITLS_HTTP_MAX_LINE_LEN);
    hdr = HttpTestGetReqHdr(ctx, &hdrLen);
    ASSERT_TRUE(hdr != NULL);
    ASSERT_EQ(hdrLen, strlen("POST /responder/ocsp HTTP/1.0\r\n"));
    ASSERT_EQ(memcmp(hdr, "POST /responder/ocsp HTTP/1.0\r\n", hdrLen), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_CTX_CREATE_TC002
 * @brief HTTP context creation enforces path length limits.
 * @expect Lengths of 1 and 1024 succeed. Lengths of 0 and 1025 report BSL_HTTP_ERR_PARAM.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CTX_CREATE_TC002(int pathLen, int expectedError)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    char path[1026] = {0}; // 1026: oversized 1025-byte path plus NUL.

    TestMemInit();
    HttpTestReset();

    (void)memset(path, '/', (size_t)pathLen);
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, path);
    if (expectedError == BSL_SUCCESS) {
        ASSERT_TRUE(ctx != NULL);
        ASSERT_TRUE(TestIsErrStackEmpty());
    } else {
        ASSERT_TRUE(ctx == NULL);
        ASSERT_EQ(BSL_ERR_GetLastError(), expectedError);
    }

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_CTX_CREATE_TC003
 * @brief HTTP context creation rejects invalid arguments.
 * @expect NULL pointers report BSL_NULL_INPUT. Other invalid arguments report BSL_HTTP_ERR_PARAM.
 *         The UIO reference count stays the same.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CTX_CREATE_TC003(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    int references = 0;

    TestMemInit();
    HttpTestReset();

    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(NULL, HITLS_HTTP_METHOD_POST, "/ocsp");
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_NULL_INPUT);
    references = uio->references.count;
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, NULL);
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_NULL_INPUT);
    ASSERT_EQ(uio->references.count, references);
    ctx = HITLS_HTTP_ReqCtxNew(uio, 1, "/ocsp");
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_HTTP_ERR_PARAM);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/a b");
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_HTTP_ERR_PARAM);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/a\tb");
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_HTTP_ERR_PARAM);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/a\rb");
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_HTTP_ERR_PARAM);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/a\r\nX-Inject: 1");
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_HTTP_ERR_PARAM);
    // 0x01: non-whitespace control character forbidden in a request path.
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/a\x01");
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_HTTP_ERR_PARAM);

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_REQ_TC001
 * @brief Setting an HTTP request copies the request body.
 * @expect After overwriting the 3-byte or 100-byte input, the original body and its Content-Length are sent.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_REQ_TC001(Hex *request, Hex *replacement, Hex *expected)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(request->len, replacement->len);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", request->x, request->len), BSL_SUCCESS);
    (void)memcpy(request->x, replacement->x, request->len);
    HttpTestSetResponse(HTTP_DESIGN_RESPONSE);
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    ASSERT_EQ(len, 5); // 5: expected response body length, in bytes.
    ASSERT_TRUE(body != NULL);
    ASSERT_EQ(memcmp(body, "HELLO", len), 0);
    ASSERT_EQ(g_httpWriteLen, expected->len);
    ASSERT_EQ(memcmp(g_httpWriteBuf, expected->x, g_httpWriteLen), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_REQ_TC002
 * @brief HTTP accepts an empty request body.
 * @expect Both NULL and non-NULL zero-length inputs send Content-Length: 0 and no body.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_REQ_TC002(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *requests[] = {NULL, (const uint8_t *)"A"};
    const uint8_t *body = NULL;
    uint32_t len = 0, i = 0;
    const char expected[] = "POST /responder/ocsp HTTP/1.0\r\n"
                            "Content-Type: application/ocsp-request\r\nContent-Length: 0\r\n\r\n";

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    for (i = 0; i < 2; i++) { // 2: NULL and non-NULL pointers with zero request length.
        ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", requests[i], 0), BSL_SUCCESS);
        HttpTestSetResponse(HTTP_DESIGN_RESPONSE);
        body = NULL;
        len = 0;
        ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
        ASSERT_EQ(g_httpWriteLen, sizeof(expected) - 1);
        ASSERT_EQ(memcmp(g_httpWriteBuf, expected, g_httpWriteLen), 0);
        ASSERT_TRUE(TestIsErrStackEmpty());
        HITLS_HTTP_ReqCtxFree(ctx);
        ctx = NULL;
        if (i == 0) {
            HttpTestReset();
            ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
            ASSERT_TRUE(ctx != NULL);
        }
    }

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_REQ_TC003
 * @brief HTTP rejects a NULL request body with a nonzero length.
 * @expect NULL with length 1 returns BSL_HTTP_ERR_PARAM. A subsequent NULL with length 0 succeeds.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_REQ_TC003(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 1), BSL_HTTP_ERR_PARAM);
    BSL_ERR_ClearError();
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0), BSL_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_REQ_TC004
 * @brief HTTP accepts a 128-byte request Content-Type.
 * @expect Setting a 128-byte Content-Type succeeds.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_REQ_TC004(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    char contentType[129] = {0}; // 129: maximum 128-byte Content-Type plus NUL.

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    (void)memset(contentType, 'a', 128); // 128: accepted Content-Type length upper bound, excluding NUL.
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, contentType, NULL, 0), BSL_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_REQ_TC005
 * @brief HTTP rejects invalid request Content-Type values.
 * @expect Blank values, oversized values and values containing control characters return BSL_HTTP_ERR_PARAM.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_REQ_TC005(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    char contentType[130] = {0}; // 130: rejected 129-byte Content-Type plus NUL.

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    (void)memset(contentType, 'a', 129); // 129: Content-Type length one byte above the allowed maximum.
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "", NULL, 0), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, " \t ", NULL, 0), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, contentType, NULL, 0), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "x\ry", NULL, 0), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "x\ny", NULL, 0), BSL_HTTP_ERR_PARAM);
    // 0x01: non-whitespace control character forbidden in a Content-Type value.
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/\x01ocsp-request", NULL, 0), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request\r\nX-Inject: 1", NULL, 0), BSL_HTTP_ERR_PARAM);

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_REQ_TC006
 * @brief HTTP rejects repeated request setup.
 * @expect Repeated setup before, during or after the exchange returns BSL_HTTP_ERR_PARAM and preserves
 *         the first request.
 * @param stage 0: before the first Exchange call;
 *              1: request fully sent, waiting for response headers;
 *              2: exchange completed.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_REQ_TC006(int stage, Hex *request, Hex *replacement, Hex *expected)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/a", request->x, request->len), BSL_SUCCESS);
    HttpTestSetResponse(HTTP_DESIGN_RESPONSE);
    if (stage == 1) {
        g_httpReadBlockFirst = 1;
        ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_UIO_IO_BUSY);
        ASSERT_TRUE(body == NULL);
        ASSERT_EQ(len, 0);
        ASSERT_EQ(g_httpWriteLen, expected->len);
    } else if (stage == 2) { // 2: the first exchange has completed before the second SetReq.
        ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    }
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/b", replacement->x, replacement->len), BSL_HTTP_ERR_PARAM);
    BSL_ERR_ClearError();
    if (stage != 2) { // 2: completed exchanges already produced their response body.
        ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    }
    ASSERT_TRUE(body != NULL);
    ASSERT_EQ(len, 5); // 5: expected response body length, in bytes.
    ASSERT_EQ(memcmp(body, "HELLO", len), 0);
    ASSERT_EQ(g_httpWriteLen, expected->len);
    ASSERT_EQ(memcmp(g_httpWriteBuf, expected->x, g_httpWriteLen), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_REQ_TC007
 * @brief HTTP request setup handles allocation failures without leaks.
 * @expect Failure at each allocation point returns BSL_MALLOC_FAIL. Freeing the context directly leaks no resources.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_REQ_TC007(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    uint32_t allocations = 0, i = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
    STUB_EnableMallocFail(false);
    STUB_ResetMallocCount();
    // 3: request body length, in bytes.
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/a", (const uint8_t *)"ABC", 3), BSL_SUCCESS);
    allocations = STUB_GetMallocCallCount();
    STUB_RESTORE(BSL_SAL_Malloc);
    ASSERT_TRUE(allocations > 0);
    ASSERT_TRUE(TestIsErrStackEmpty());
    HITLS_HTTP_ReqCtxFree(ctx);
    ctx = NULL;

    for (i = 0; i < allocations; i++) {
        HttpTestReset();
        ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
        ASSERT_TRUE(ctx != NULL);
        STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
        STUB_EnableMallocFail(true);
        STUB_ResetMallocCount();
        STUB_SetMallocFailIndex(i);
        // 3: request body length, in bytes.
        ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/a", (const uint8_t *)"ABC", 3), BSL_MALLOC_FAIL);
        ASSERT_TRUE(STUB_GetMallocCallCount() > i);
        STUB_RESTORE(BSL_SAL_Malloc);
        STUB_EnableMallocFail(false);
        HITLS_HTTP_ReqCtxFree(ctx);
        ctx = NULL;
        BSL_ERR_ClearError();
    }

EXIT:
    STUB_RESTORE(BSL_SAL_Malloc);
    STUB_EnableMallocFail(false);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_ADD_HEADER_TC001
 * @brief HTTP accepts 128-byte request header names.
 * @expect The full 128-byte name and its value are appended.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_ADD_HEADER_TC001(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    char name[129] = {0}, expected[134] = {0}; // 129: name plus NUL; 134: 128-byte name, 5-byte field suffix and NUL.
    uint32_t hdrLen = 0;
    const uint8_t *hdr = NULL;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    (void)memset(name, 'A', 128); // 128: maximum accepted header-name length, excluding NUL.
    (void)memset(expected, 'A', 128); // 128: full header-name prefix in the expected field.
    (void)memcpy(expected + 128, ": v\r\n", 5); // 128: suffix offset after the name; 5: bytes in ": v\r\n".
    ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, name, "v"), BSL_SUCCESS);
    hdr = HttpTestGetReqHdr(ctx, &hdrLen);
    ASSERT_TRUE(hdr != NULL);
    ASSERT_TRUE(HttpTestHdrContains((const char *)hdr, hdrLen, expected));
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_ADD_HEADER_REJECT_TC001
 * @brief HTTP rejects invalid header names, invalid values and reserved headers.
 * @expect Each attempt returns BSL_HTTP_ERR_PARAM and preserves the original header length and bytes.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_ADD_HEADER_REJECT_TC001(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    char longName[130] = {0}; // 130: oversized 129-byte header name plus NUL.
    char longValue[4098] = {0}; // 4098: oversized 4097-byte header value plus NUL.
    const struct {
        const char *name;
        const char *value;
    } invalid[] = {
        {NULL, "v"}, {longName, "v"}, {"", "v"}, {"X:Name", "v"},
        // 0x01: forbidden control character; 0x80: forbidden non-ASCII header-name byte.
        {"X Name", "v"}, {"X\x01Name", "v"}, {"X\x80Name", "v"},
        {"Host", NULL}, {"Host", longValue}, {"Host", "bad\x01value"},
        {"Host", "1\r\nSet-Cookie: evil=1"}, {"Host", "bad\r\nX-Inject: 1"},
        {"Content-Type", "x"}, {"Content-Length", "x"}, {"Transfer-Encoding", "x"}, {"Connection", "x"},
        {"content-type", "x"}, {"content-length", "x"}, {"transfer-encoding", "x"}, {"connection", "x"}
    };
    uint8_t *before = NULL;
    const uint8_t *hdr = NULL;
    uint32_t beforeLen = 0, hdrLen = 0, i = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(NULL, "Accept", "x"), BSL_HTTP_ERR_PARAM);
    (void)memset(longName, 'A', 129); // 129: header name one byte above the 128-byte limit.
    (void)memset(longValue, 'a', 4097); // 4097: first rejected header-value length.
    hdr = HttpTestGetReqHdr(ctx, &beforeLen);
    ASSERT_TRUE(hdr != NULL);
    before = BSL_SAL_Dump(hdr, beforeLen);
    ASSERT_TRUE(before != NULL);
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, invalid[i].name, invalid[i].value), BSL_HTTP_ERR_PARAM);
        hdr = HttpTestGetReqHdr(ctx, &hdrLen);
        ASSERT_TRUE(hdr != NULL);
        ASSERT_EQ(hdrLen, beforeLen);
        ASSERT_EQ(memcmp(hdr, before, hdrLen), 0);
    }

EXIT:
    BSL_SAL_Free(before);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_ADD_HEADER_TC002
 * @brief HTTP request headers accept empty, HTAB and 4096-byte values.
 * @expect Each valid value is appended in full, including the HTAB byte.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_ADD_HEADER_TC002(int valueLen, int valueByte)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    char value[4097] = {0}; // 4097: maximum 4096-byte header value plus NUL.
    const uint8_t *hdr = NULL;
    uint32_t beforeLen = 0, hdrLen = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    (void)memset(value, valueByte, (size_t)valueLen);
    hdr = HttpTestGetReqHdr(ctx, &beforeLen);
    ASSERT_TRUE(hdr != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, "X-Test", value), BSL_SUCCESS);
    hdr = HttpTestGetReqHdr(ctx, &hdrLen);
    ASSERT_TRUE(hdr != NULL);
    ASSERT_EQ(hdrLen, beforeLen + 10 + (uint32_t)valueLen); // 10: 8-byte "X-Test: " prefix plus 2-byte CRLF.
    ASSERT_EQ(memcmp(hdr + beforeLen, "X-Test: ", 8), 0); // 8: byte length of the "X-Test: " prefix.
    ASSERT_EQ(memcmp(hdr + beforeLen + 8, value, (size_t)valueLen), 0); // 8: value offset after the "X-Test: " prefix.
    ASSERT_EQ(memcmp(hdr + hdrLen - 2, "\r\n", 2), 0); // 2: CRLF suffix length and its offset from the end.
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_ADD_HEADER_TC003
 * @brief HTTP enforces the request header count limit.
 * @expect The first two additions succeed. The third returns BSL_HTTP_ERR_PARAM and preserves existing headers.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_ADD_HEADER_TC003(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    uint32_t limit = 2, hdrLen = 0, beforeLen = 0; // 2: custom request-header quota.
    const uint8_t *hdr = NULL;
    uint8_t *before = NULL;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_RESP_HDR_LINES, &limit, sizeof(limit)), BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, "X-A", "1"), BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, "X-B", "2"), BSL_SUCCESS); // 2: value of the second custom header.
    hdr = HttpTestGetReqHdr(ctx, &beforeLen);
    ASSERT_TRUE(hdr != NULL);
    before = BSL_SAL_Dump(hdr, beforeLen);
    ASSERT_TRUE(before != NULL);
    // 3: value of the rejected third custom header.
    ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, "X-C", "3"), BSL_HTTP_ERR_PARAM);
    hdr = HttpTestGetReqHdr(ctx, &hdrLen);
    ASSERT_TRUE(hdr != NULL);
    ASSERT_EQ(hdrLen, beforeLen);
    ASSERT_EQ(memcmp(hdr, before, hdrLen), 0);
    // 2: retained value of the second custom header.
    ASSERT_TRUE(HttpTestHdrContains((const char *)hdr, hdrLen, "X-A: 1\r\nX-B: 2\r\n"));

EXIT:
    BSL_SAL_Free(before);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_CONFIG_FREEZE_TC001
 * @brief Starting an HTTP exchange freezes request headers and transfer settings.
 * @expect Configuration changes fail when blocked before any bytes are sent, after a partial write or after
 *         completion. Both initial setup orders succeed.
 * @param stage 0: BUSY before sending any request byte;
 *              1: BUSY after sending one request byte;
 *              2: exchange completed.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CONFIG_FREEZE_TC001(int headerFirst, int stage)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0, limit = 8; // 8: rejected body cap in bytes and timeout in seconds.
    const char *expected = NULL;

    TestMemInit();
    HttpAppendReset();
    uio = HttpAppendNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    if (headerFirst) {
        ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, "Host", "ocsp.test"), BSL_SUCCESS);
    }
    // 3: request body length, in bytes.
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", (const uint8_t *)"ABC", 3), BSL_SUCCESS);
    if (!headerFirst) {
        ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, "Host", "ocsp.test"), BSL_SUCCESS);
    }
    HttpTestSetResponse(HTTP_DESIGN_RESPONSE);
    if (stage == 0) {
        g_httpWriteBusyAt = 1;
        ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_UIO_IO_BUSY);
        ASSERT_EQ(g_httpWriteLen, 0);
    } else if (stage == 1) {
        g_httpMaxWrite = 1;
        g_httpWriteBusyAt = 2; // 2: the write after one successfully sent byte returns BUSY.
        ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_UIO_IO_BUSY);
        ASSERT_EQ(g_httpWriteLen, 1);
    } else {
        ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    }
    ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, "X-Late", "1"), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_RESP_LEN, &limit, sizeof(limit)), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, "text/html", 0),
              BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_TIMEOUT, &limit, sizeof(limit)), BSL_HTTP_ERR_PARAM);
    BSL_ERR_ClearError();
    g_httpMaxWrite = 0;
    if (stage != 2) { // 2: the exchange has already completed before the freeze checks.
        ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    }
    if (headerFirst) {
        expected = "POST /responder/ocsp HTTP/1.0\r\nHost: ocsp.test\r\n"
                   // 3: expected ABC request body length, in bytes.
                   "Content-Type: text/plain\r\nContent-Length: 3\r\n\r\nABC";
    } else {
        expected = "POST /responder/ocsp HTTP/1.0\r\nContent-Type: text/plain\r\n"
                   "Content-Length: 3\r\nHost: ocsp.test\r\n\r\nABC"; // 3: expected ABC request body length, in bytes.
    }
    ASSERT_EQ(g_httpWriteLen, strlen(expected));
    ASSERT_EQ(memcmp(g_httpWriteBuf, expected, g_httpWriteLen), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_RESPLIMIT_TC001
 * @brief HTTP accepts boundary values and rejects zero for the response body and header count limits.
 * @expect Boundary and typical values can be read back. Zero returns BSL_HTTP_ERR_PARAM and preserves
 *         the default or current setting.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_RESPLIMIT_TC001(int setCmd, int getCmd, int sample)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    uint32_t values[] = {1, (uint32_t)sample, UINT32_MAX};
    uint32_t actual = 0, initial = 0, zero = 0, i = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, getCmd, &initial, sizeof(initial)), BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, setCmd, &zero, sizeof(zero)), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, getCmd, &actual, sizeof(actual)), BSL_SUCCESS);
    ASSERT_EQ(actual, initial);
    BSL_ERR_ClearError();
    for (i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, setCmd, &values[i], sizeof(values[i])), BSL_SUCCESS);
        ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, getCmd, &actual, sizeof(actual)), BSL_SUCCESS);
        ASSERT_EQ(actual, values[i]);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, setCmd, &zero, sizeof(zero)), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, getCmd, &actual, sizeof(actual)), BSL_SUCCESS);
    ASSERT_EQ(actual, UINT32_MAX);

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_LINELIMIT_TC001
 * @brief HTTP enforces the allowed range for the line length limit.
 * @expect 2048, 256 and 4096 can be read back. Values of 0, 255 and 4097 return BSL_HTTP_ERR_PARAM and retain 4096.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_LINELIMIT_TC001(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    // 256/4096: bounds; 2048: interior value; 0/255/4097: rejected line-length limits.
    uint32_t valid[] = {2048, 256, 4096}, invalid[] = {0, 255, 4097};
    uint32_t actual = 0, i = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    for (i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_LINE_LEN, &valid[i], sizeof(valid[i])),
                  BSL_SUCCESS);
        ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_MAX_LINE_LEN, &actual, sizeof(actual)), BSL_SUCCESS);
        ASSERT_EQ(actual, valid[i]);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_LINE_LEN, &invalid[i], sizeof(invalid[i])),
                  BSL_HTTP_ERR_PARAM);
        ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_MAX_LINE_LEN, &actual, sizeof(actual)), BSL_SUCCESS);
        ASSERT_EQ(actual, 4096); // 4096: previous line-buffer size retained after rejecting an invalid limit.
    }

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_LINELIMIT_TC002
 * @brief HTTP preserves the line length limit if line buffer allocation fails.
 * @expect Allocation failure returns BSL_MALLOC_FAIL and the limit stays at 4096 bytes.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_LINELIMIT_TC002(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    // 256: requested minimum line-buffer capacity, in bytes.
    uint32_t value = 256;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
    STUB_ResetMallocCount();
    STUB_SetMallocFailIndex(0);
    STUB_EnableMallocFail(true);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_LINE_LEN, &value, sizeof(value)), BSL_MALLOC_FAIL);
    ASSERT_TRUE(STUB_GetMallocCallCount() > 0);
    STUB_RESTORE(BSL_SAL_Malloc);
    STUB_EnableMallocFail(false);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_MAX_LINE_LEN, &value, sizeof(value)), BSL_SUCCESS);
    ASSERT_EQ(value, HITLS_HTTP_MAX_LINE_LEN); // original line-buffer capacity retained after allocation failure.

EXIT:
    STUB_RESTORE(BSL_SAL_Malloc);
    STUB_EnableMallocFail(false);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_CTRL_PARAM_TC001
 * @brief HTTP control rejects invalid arguments and unknown commands.
 * @expect NULL pointers, incorrect lengths and unknown commands return BSL_HTTP_ERR_PARAM.
 *         All three limits retain their default values.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CTRL_PARAM_TC001(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    uint32_t value = 8, actual = 0; // 8: sample control value; invalid pointer or length must be rejected first.
    uint32_t i = 0;
    const int32_t cmds[] = {
        HITLS_HTTP_CTRL_SET_MAX_RESP_LEN, HITLS_HTTP_CTRL_SET_MAX_RESP_HDR_LINES,
        HITLS_HTTP_CTRL_SET_MAX_LINE_LEN, HITLS_HTTP_CTRL_SET_TIMEOUT,
        HITLS_HTTP_CTRL_GET_MAX_RESP_LEN, HITLS_HTTP_CTRL_GET_MAX_RESP_HDR_LINES,
        HITLS_HTTP_CTRL_GET_MAX_LINE_LEN, HITLS_HTTP_CTRL_GET_RESP_STATUS
    };

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    for (i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
        ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, cmds[i], NULL, sizeof(value)), BSL_HTTP_ERR_PARAM);
        ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, cmds[i], &value, sizeof(value) - 1), BSL_HTTP_ERR_PARAM);
        ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, cmds[i], &value, sizeof(value) + 1), BSL_HTTP_ERR_PARAM);
    }
    // 0x7fffffff: command value outside the supported HTTP control enum.
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, 0x7fffffff, &value, sizeof(value)), BSL_HTTP_ERR_PARAM);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_MAX_RESP_LEN, &actual, sizeof(actual)), BSL_SUCCESS);
    ASSERT_EQ(actual, HITLS_HTTP_DEFAULT_MAX_RESP_LEN);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_MAX_RESP_HDR_LINES, &actual, sizeof(actual)), BSL_SUCCESS);
    ASSERT_EQ(actual, HITLS_HTTP_DEFAULT_MAX_RESP_HDR_LINES);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_MAX_LINE_LEN, &actual, sizeof(actual)), BSL_SUCCESS);
    ASSERT_EQ(actual, HITLS_HTTP_MAX_LINE_LEN);

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_CONTENTTYPE_TC001
 * @brief HTTP accepts NULL and 128-byte values for the expected Content-Type.
 * @expect NULL disables the check. The 128-byte value is copied and still matches after the input buffer changes.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_CONTENTTYPE_TC001(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    // 129: 128-byte type plus NUL; 256: complete response buffer capacity.
    char contentType[129] = {0}, response[256] = {0};
    const uint8_t *body = NULL;
    uint32_t len = 0;
    int written = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    (void)memset(contentType, 'a', 128); // 128: maximum expected Content-Type length, excluding NUL.
    written = snprintf(response, sizeof(response),
                       // 200: OK status; 5: declared HELLO body length, in bytes.
                       "HTTP/1.0 200 OK\r\nContent-Type: %s\r\nContent-Length: 5\r\n\r\nHELLO", contentType);
    ASSERT_TRUE(written > 0 && (size_t)written < sizeof(response));
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, NULL, 0), BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, contentType, 0), BSL_SUCCESS);
    (void)memset(contentType, 'b', 128); // 128: overwrite the entire original Content-Type after it is copied.
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponse(response);
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    ASSERT_TRUE(body != NULL);
    ASSERT_EQ(len, 5); // 5: expected response body length, in bytes.
    ASSERT_EQ(memcmp(body, "HELLO", len), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_CONTENTTYPE_TC002
 * @brief Expected HTTP Content-Type validation rejects oversized values and a nonzero valLen.
 * @expect A 129-byte value or a nonzero valLen returns BSL_HTTP_ERR_PARAM.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_CONTENTTYPE_TC002(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    char contentType[130] = {0}; // 130: rejected 129-byte expected Content-Type plus NUL.

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    (void)memset(contentType, 'a', 129); // 129: expected Content-Type one byte above the 128-byte limit.
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, contentType, 0), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, "text/plain", 1), BSL_HTTP_ERR_PARAM);

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_CHECK_CONTENTTYPE_TC001
 * @brief HTTP exchanges succeed when the Content-Type matches or the check is disabled.
 * @expect Matches with parameters or trailing OWS, an explicitly disabled check and a check disabled by
 *         default all return HELLO.
 * @param mode 0: check application/ocsp-response;
 *             1: set then cancel the expected content type;
 *             2: leave content-type checking disabled by default.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CHECK_CONTENTTYPE_TC001(Hex *response, int mode)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    if (mode != 2) { // 2: leave the default expected content type unset.
        ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, "application/ocsp-response", 0),
                  BSL_SUCCESS);
    }
    if (mode == 1) {
        ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, NULL, 0), BSL_SUCCESS);
    }
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    ASSERT_TRUE(body != NULL);
    ASSERT_EQ(len, 5); // 5: expected response body length, in bytes.
    ASSERT_EQ(memcmp(body, "HELLO", len), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_CHECK_CONTENTTYPE_TC002
 * @brief HTTP rejects missing or mismatched Content-Type when a type is expected.
 * @expect The exchange returns BSL_HTTP_ERR_CONTENT_TYPE with a NULL body and zero length.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CHECK_CONTENTTYPE_TC002(Hex *response)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, "application/ocsp-response", 0),
              BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_HTTP_ERR_CONTENT_TYPE);
    ASSERT_TRUE(body == NULL);
    ASSERT_EQ(len, 0);

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_TIMEOUT_TC001
 * @brief HTTP exchanges succeed before the deadline or with the timeout disabled.
 * @expect Both cases return HELLO.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_TIMEOUT_TC001(int timeout, int exchangeTime)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0, seconds = (uint32_t)timeout;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    STUB_REPLACE(BSL_SAL_SysTimeGet, HttpTestSysTime);
    g_httpTestUtc = 1000; // 1000: baseline simulated UTC time, in seconds.
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_TIMEOUT, &seconds, sizeof(seconds)), BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponse(HTTP_DESIGN_RESPONSE);
    g_httpTestUtc = exchangeTime;
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    ASSERT_TRUE(body != NULL);
    ASSERT_EQ(len, 5); // 5: expected response body length, in bytes.
    ASSERT_EQ(memcmp(body, "HELLO", len), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    STUB_RESTORE(BSL_SAL_SysTimeGet);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_TIMEOUT_TC002
 * @brief HTTP stops sending and receiving when the exchange reaches its deadline.
 * @expect At the deadline, the exchange returns BSL_HTTP_ERR_TIMEOUT without further I/O calls.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_TIMEOUT_TC002(int busyFirst)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0, seconds = 10, calls = 0; // 10: transfer timeout, in seconds.

    TestMemInit();
    HttpAppendReset();
    uio = HttpAppendNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    STUB_REPLACE(BSL_SAL_SysTimeGet, HttpTestSysTime);
    g_httpTestUtc = 1000; // 1000: simulated UTC time when setting the transfer deadline.
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_TIMEOUT, &seconds, sizeof(seconds)), BSL_SUCCESS);
    // 3: request body length, in bytes.
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", (const uint8_t *)"ABC", 3), BSL_SUCCESS);
    HttpTestSetResponse(HTTP_DESIGN_RESPONSE);
    if (busyFirst) {
        g_httpMaxWrite = 1;
        g_httpWriteBusyAt = 2; // 2: return BUSY on the write after one byte has been sent.
        ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_UIO_IO_BUSY);
        ASSERT_EQ(g_httpWriteLen, 1);
    }
    g_httpTestUtc = 1010; // 1010: exact deadline, 1000 + 10 seconds.
    calls = g_httpWriteCalls + g_httpReadCalls + g_httpFlushCalls;
    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_HTTP_ERR_TIMEOUT);
    ASSERT_EQ(g_httpWriteCalls + g_httpReadCalls + g_httpFlushCalls, calls);
    ASSERT_TRUE(body == NULL);
    ASSERT_EQ(len, 0);

EXIT:
    STUB_RESTORE(BSL_SAL_SysTimeGet);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SET_TIMEOUT_TC003
 * @brief SET_TIMEOUT propagates clock errors instead of reporting BSL_HTTP_ERR_PARAM.
 * @expect The SAL error from BSL_SAL_SysTimeGet or BSL_SAL_DateToUtcTimeConvert is returned unchanged.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SET_TIMEOUT_TC003(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    uint32_t seconds = 10; /* 10: positive timeout so the clock is queried. */

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    STUB_REPLACE(BSL_SAL_SysTimeGet, HttpFailSysTime);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_TIMEOUT, &seconds, sizeof(seconds)),
              BSL_SAL_TIME_SYS_ERROR);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SAL_TIME_SYS_ERROR);
    STUB_RESTORE(BSL_SAL_SysTimeGet);

    STUB_REPLACE(BSL_SAL_DateToUtcTimeConvert, HttpFailDateToUtc);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_TIMEOUT, &seconds, sizeof(seconds)),
              BSL_INTERNAL_EXCEPTION);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_INTERNAL_EXCEPTION);
    STUB_RESTORE(BSL_SAL_DateToUtcTimeConvert);

EXIT:
    STUB_RESTORE(BSL_SAL_SysTimeGet);
    STUB_RESTORE(BSL_SAL_DateToUtcTimeConvert);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_EXCHANGE_TC039
 * @brief HTTP exchanges reject invalid arguments.
 * @expect NULL pointers and invalid initial output values return BSL_HTTP_ERR_PARAM.
 * @note Design: SDV_BSL_HTTP_EXCHANGE_TC001.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_EXCHANGE_TC039(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    const uint8_t marker = 0;
    uint32_t len = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(NULL, &body, &len), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, NULL, &len), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, NULL), BSL_HTTP_ERR_PARAM);
    body = &marker;
    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_HTTP_ERR_PARAM);
    body = NULL;
    len = 1;
    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_HTTP_ERR_PARAM);

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_EXCHANGE_TC040
 * @brief An HTTP exchange can recover after the request is set.
 * @expect The exchange returns BSL_HTTP_ERR_REQ_NOT_SET before request setup and HELLO afterward.
 * @note Design: SDV_BSL_HTTP_EXCHANGE_TC002.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_EXCHANGE_TC040(void)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;

    TestMemInit();
    HttpAppendReset();
    uio = HttpAppendNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_HTTP_ERR_REQ_NOT_SET);
    ASSERT_EQ(g_httpWriteCalls + g_httpReadCalls + g_httpFlushCalls, 0);
    BSL_ERR_ClearError();
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponse(HTTP_DESIGN_RESPONSE);
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    ASSERT_TRUE(body != NULL);
    ASSERT_EQ(len, 5); // 5: expected response body length, in bytes.
    ASSERT_EQ(memcmp(body, "HELLO", len), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_SEND_RETRY_TC001
 * @brief HTTP retries short writes and busy I/O.
 * @expect Writes returning BUSY or SUCCESS with zero bytes, busy flushes and zero-byte reads can be retried.
 *         The full request is sent exactly once.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_SEND_RETRY_TC001(int writeRet)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;
    const char expected[] = "POST /responder/ocsp HTTP/1.0\r\n"
                            // 3: expected ABC request body length, in bytes.
                            "Content-Type: text/plain\r\nContent-Length: 3\r\n\r\nABC";

    TestMemInit();
    HttpAppendReset();
    uio = HttpAppendNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    // 3: request body length, in bytes.
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", (const uint8_t *)"ABC", 3), BSL_SUCCESS);
    HttpTestSetResponse(HTTP_DESIGN_RESPONSE);
    g_httpMaxWrite = 1;
    if (writeRet == BSL_SUCCESS) {
        g_httpWriteBlockFirst = 1;
    } else {
        g_httpWriteBusyAt = 1;
    }
    g_httpReadBlockFirst = 1;
    g_httpFlushBusyAt = 1;
    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_UIO_IO_BUSY);
    ASSERT_EQ(g_httpWriteLen, 0);
    ASSERT_TRUE(body == NULL);
    ASSERT_EQ(len, 0);
    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_UIO_IO_BUSY);
    ASSERT_EQ(g_httpFlushCalls, 1);
    ASSERT_EQ(g_httpWriteLen, sizeof(expected) - 1);
    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_UIO_IO_BUSY);
    ASSERT_EQ(g_httpReadCalls, 1);
    ASSERT_TRUE(body == NULL);
    ASSERT_EQ(len, 0);
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    ASSERT_TRUE(body != NULL);
    ASSERT_EQ(len, 5); // 5: expected response body length, in bytes.
    ASSERT_EQ(memcmp(body, "HELLO", len), 0);
    ASSERT_EQ(g_httpWriteLen, sizeof(expected) - 1);
    ASSERT_EQ(memcmp(g_httpWriteBuf, expected, g_httpWriteLen), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_IO_ERROR_TC001
 * @brief HTTP latches send and receive errors.
 * @expect Each stage propagates BSL_UIO_IO_EXCEPTION. Later calls return the same error without further I/O.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_IO_ERROR_TC001(int phase)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0, calls = 0;

    TestMemInit();
    HttpAppendReset();
    uio = HttpAppendNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    // 3: request body length, in bytes.
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", (const uint8_t *)"ABC", 3), BSL_SUCCESS);
    HttpTestSetResponse(HTTP_DESIGN_RESPONSE);
    switch (phase) {
        case 0:
            g_httpWriteFailAt = 1;
            break;
        case 1:
            g_httpWriteFailAt = 2; // 2: fail the request-body write after the first header write.
            break;
        case 2: // 2: inject the failure during FLUSH.
            g_httpFlushRet = BSL_UIO_IO_EXCEPTION;
            break;
        case 3: // 3: inject the failure while reading response headers.
            g_httpReadFailAt = 1;
            break;
        case 4: // 4: inject the failure while reading the response body.
            // 5: exclude the HELLO body so the first read contains only headers.
            g_httpMaxRead = (uint32_t)strlen(HTTP_DESIGN_RESPONSE) - 5;
            g_httpReadFailAt = 2; // 2: fail the body read after the first header read.
            break;
        default:
            ASSERT_TRUE(false);
    }
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_UIO_IO_EXCEPTION);
    ASSERT_TRUE(body == NULL);
    ASSERT_EQ(len, 0);
    calls = g_httpWriteCalls + g_httpReadCalls + g_httpFlushCalls;
    g_httpWriteFailAt = 0;
    g_httpReadFailAt = 0;
    g_httpFlushRet = BSL_SUCCESS;
    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_UIO_IO_EXCEPTION);
    ASSERT_EQ(g_httpWriteCalls + g_httpReadCalls + g_httpFlushCalls, calls);
    ASSERT_TRUE(body == NULL);
    ASSERT_EQ(len, 0);

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_PARSE_STATUS_TC001
 * @brief HTTP accepts status lines for versions 1.0, 1.1 and 1.12.
 * @expect All three versions return HELLO and report status 200.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_PARSE_STATUS_TC001(Hex *response)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;
    uint32_t status = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);
    g_httpEof = 1;

    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_RESP_STATUS, &status, sizeof(status)), BSL_SUCCESS);
    ASSERT_EQ(status, 200); // 200: expected HTTP OK status.

    ASSERT_TRUE(body != NULL);
    ASSERT_EQ(len, 5); // 5: expected response body length, in bytes.
    ASSERT_EQ(memcmp(body, "HELLO", len), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_PARSE_RESPONSE_REJECT_TC001
 * @brief Reject malformed responses, pre-read Content-Length overflow and Transfer-Encoding.
 * @expect RESP_PARSE with NULL/0 output; overflow rejection covers only bytes already read.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_PARSE_RESPONSE_REJECT_TC001(Hex *response)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);
    g_httpEof = 1;

    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_HTTP_ERR_RESP_PARSE);
    ASSERT_TRUE(body == NULL);
    ASSERT_EQ(len, 0);

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_PARSE_STATUS_TC002
 * @brief HTTP rejects non-200 responses.
 * @expect The exchange returns BSL_HTTP_ERR_RESP_STATUS, preserves the status and leaves the body unread.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_PARSE_STATUS_TC002(Hex *response, int expectedStatus)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;
    uint32_t status = 0;
    const char expected[] = "POST /responder/ocsp HTTP/1.0\r\n"
                            "Content-Type: text/plain\r\nContent-Length: 0\r\n\r\n";

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, "application/ocsp-response", 0),
              BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);
    g_httpEof = 1;

    g_httpMaxRead = 1;
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_HTTP_ERR_RESP_STATUS);
    ASSERT_TRUE(body == NULL);
    ASSERT_EQ(len, 0);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_RESP_STATUS, &status, sizeof(status)), BSL_SUCCESS);
    ASSERT_EQ(status, (uint32_t)expectedStatus);
    ASSERT_EQ(g_httpRespRead, (uint32_t)((const uint8_t *)memchr(response->x, '\n', response->len) - response->x + 1));
    ASSERT_EQ(g_httpWriteLen, sizeof(expected) - 1);
    ASSERT_EQ(memcmp(g_httpWriteBuf, expected, g_httpWriteLen), 0);

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_PARSE_HEADER_TC001
 * @brief HTTP ignores invalid headers and names resembling Content-Length.
 * @expect These fields leave the length unset. The full body is returned at EOF.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_PARSE_HEADER_TC001(Hex *response, Hex *expectedBody, int eof)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);
    g_httpEof = eof;

    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    ASSERT_TRUE(body != NULL);
    ASSERT_EQ(len, expectedBody->len);
    ASSERT_EQ(memcmp(body, expectedBody->x, len), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_PARSE_DUP_HEADER_TC001
 * @brief HTTP accepts equivalent duplicate Content-Length and Content-Type response headers.
 * @expect Equivalent duplicates of either header return HELLO.
 * @param eof 0: exhausted response returns SUCCESS/0; 1: exhausted response returns EOF.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_PARSE_DUP_HEADER_TC001(Hex *response, int eof)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);
    g_httpEof = eof;
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);

    ASSERT_TRUE(body != NULL);
    ASSERT_EQ(len, 5); // 5: expected response body length, in bytes.
    ASSERT_EQ(memcmp(body, "HELLO", len), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_CHECK_HEADERCOUNT_TC001
 * @brief HTTP enforces the response header count limit.
 * @expect Two header lines succeed and three return BSL_HTTP_ERR_RESP_HDR_LINES.
 *         The count excludes the status line and the blank line.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CHECK_HEADERCOUNT_TC001(Hex *response, int expectedRet)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;
    uint32_t limit = 2; // 2: response header-line quota, excluding status and blank lines.

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_RESP_HDR_LINES, &limit, sizeof(limit)), BSL_SUCCESS);

    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);
    g_httpEof = 1;

    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), expectedRet);
    if (expectedRet == BSL_SUCCESS) {
        ASSERT_TRUE(body != NULL);
        ASSERT_EQ(len, 5); // 5: expected response body length, in bytes.
        ASSERT_EQ(memcmp(body, "HELLO", len), 0);
        ASSERT_TRUE(TestIsErrStackEmpty());
    } else {
        ASSERT_TRUE(body == NULL);
        ASSERT_EQ(len, 0);
    }

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_PARSE_LINE_TC001
 * @brief HTTP responses accept LF and CRLF line endings.
 * @expect LF, CRLF, the 256-byte boundary and CRLF split across reads all return HELLO.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_PARSE_LINE_TC001(Hex *response)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;
    uint32_t limit = 256; // 256: minimum line-buffer capacity for LF and CRLF boundary cases.

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_LINE_LEN, &limit, sizeof(limit)), BSL_SUCCESS);

    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);

    g_httpMaxRead = 1;
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);

    ASSERT_TRUE(body != NULL);
    ASSERT_EQ(len, 5); // 5: expected response body length, in bytes.
    ASSERT_EQ(memcmp(body, "HELLO", len), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_PARSE_LINE_TC002
 * @brief HTTP rejects a line that fills the buffer without an LF.
 * @expect An oversized line returns BSL_HTTP_ERR_RESP_LINE_TOO_LONG.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_PARSE_LINE_TC002(Hex *response, int maxRead)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;
    uint32_t limit = 256; // 256: configured response line-buffer capacity, in bytes.

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_LINE_LEN, &limit, sizeof(limit)), BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);
    g_httpMaxRead = (uint32_t)maxRead;
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_HTTP_ERR_RESP_LINE_TOO_LONG);
    ASSERT_TRUE(body == NULL);
    ASSERT_EQ(len, 0);

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_READ_FIXEDBODY_TC001
 * @brief HTTP accepts fixed-length responses with an empty body or a body at the size limit.
 * @expect Lengths of 0 and 8 succeed with the expected output length and contents.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_READ_FIXEDBODY_TC001(Hex *response, Hex *expectedBody)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;
    uint32_t limit = 8; // 8: response body cap for the zero-length and exact-cap cases.

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_RESP_LEN, &limit, sizeof(limit)), BSL_SUCCESS);

    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);
    g_httpEof = 1;

    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    ASSERT_EQ(len, expectedBody->len);
    if (len == 0) {
        ASSERT_TRUE(body == NULL);
    } else {
        ASSERT_TRUE(body != NULL);
        ASSERT_EQ(memcmp(body, expectedBody->x, len), 0);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_READ_FIXEDBODY_TC002
 * @brief HTTP rejects oversized and truncated fixed-length responses.
 * @expect Exceeding the limit returns BSL_HTTP_ERR_RESP_TOO_LARGE. Premature EOF propagates BSL_UIO_IO_EOF.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_READ_FIXEDBODY_TC002(Hex *response, int expectedRet)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;
    uint32_t limit = 8; // 8: response body cap for overflow and premature-EOF cases.

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_RESP_LEN, &limit, sizeof(limit)), BSL_SUCCESS);

    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);
    g_httpEof = 1;

    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), expectedRet);
    ASSERT_TRUE(body == NULL);
    ASSERT_EQ(len, 0);

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_BSL_HTTP_READ_EOFBODY_TC001
 * @brief HTTP reads responses without Content-Length until EOF and enforces the size limit.
 * @expect EOF after 7 or 8 bytes succeeds. BUSY after 8 bytes can be retried.
 *         One more byte returns BSL_HTTP_ERR_RESP_TOO_LARGE.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_READ_EOFBODY_TC001(Hex *response, Hex *expectedBody, int appendByte, int bodyLimit, int expectedRet)
{
    BSL_UIO *uio = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0;
    uint32_t limit = (uint32_t)bodyLimit;

    TestMemInit();
    HttpTestReset();
    uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_RESP_LEN, &limit, sizeof(limit)), BSL_SUCCESS);

    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "text/plain", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(response->x, response->len);
    g_httpEof = 1;

    if (appendByte) {
        g_httpEof = 0;
        g_httpRespLen--;
        ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_UIO_IO_BUSY);
        ASSERT_EQ(g_httpRespRead, g_httpRespLen);
        ASSERT_TRUE(body == NULL);
        ASSERT_EQ(len, 0);
        g_httpRespLen++;
        ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), expectedRet);
        ASSERT_TRUE(body == NULL);
        ASSERT_EQ(len, 0);
    } else {
        ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), expectedRet);
        if (expectedRet == BSL_SUCCESS) {
            ASSERT_TRUE(body != NULL);
            ASSERT_EQ(len, expectedBody->len);
            ASSERT_EQ(memcmp(body, expectedBody->x, len), 0);
            ASSERT_TRUE(TestIsErrStackEmpty());
        } else {
            ASSERT_TRUE(body == NULL);
            ASSERT_EQ(len, 0);
        }
    }

EXIT:
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_UIO_TC039
 * @title  A response header truncated by a peer close is reported as the transport EOF
 * @precon  nan
 * @brief
 *    1. Drive Exchange against a response whose header block is never terminated
 *       (no blank line) while the peer closes the connection.
 *    2. Call Exchange again on the failed context.
 * @expect
 *    1. The transport code BSL_UIO_IO_EOF is returned unchanged and latched, so the
 *       second call returns it again without an out-parameter update.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_UIO_TC039(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0), BSL_SUCCESS);
    static const char partialHdr[] = "HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\n";
    HttpTestSetResponseBuf((const uint8_t *)partialHdr, (uint32_t)strlen(partialHdr));
    g_httpEof = 1;
    ASSERT_EQ(HttpTestDrive(ctx, NULL, NULL, NULL), BSL_UIO_IO_EOF);
    const uint8_t *body = NULL;
    uint32_t len = 0;
    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_UIO_IO_EOF);
    ASSERT_TRUE(body == NULL);
    ASSERT_EQ(len, 0);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_UIO_TC040
 * @title  A declared Content-Length body truncated by a peer close is reported as the transport EOF
 * @precon  nan
 * @brief
 *    1. Drive Exchange against a response declaring Content-Length: 10 but carrying
 *       only 5 body bytes while the peer closes the connection.
 * @expect
 *    1. The transport code BSL_UIO_IO_EOF is returned unchanged instead of a parse error.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_UIO_TC040(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0), BSL_SUCCESS);
    static const char partialBody[] = "HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\n"
                                      "Content-Length: 10\r\n\r\n12345";
    HttpTestSetResponseBuf((const uint8_t *)partialBody, (uint32_t)strlen(partialBody));
    g_httpEof = 1;
    ASSERT_EQ(HttpTestDrive(ctx, NULL, NULL, NULL), BSL_UIO_IO_EOF);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_UIO_TC041
 * @title  A transport would-block is passed through and the transfer resumes on retry
 * @precon  nan
 * @brief
 *    1. Make the stub read return BSL_UIO_IO_BUSY and drive Exchange once.
 *    2. Clear the would-block condition and drive Exchange until completion.
 * @expect
 *    1. The first call returns BSL_UIO_IO_BUSY unchanged (not latched as an error).
 *    2. The retry completes with BSL_SUCCESS and the full body.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_UIO_TC041(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponse(RESP_OK);
    g_httpReadRet = BSL_UIO_IO_BUSY;
    const uint8_t *body = NULL;
    uint32_t len = 0;
    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_UIO_IO_BUSY);
    g_httpReadRet = BSL_SUCCESS;
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    ASSERT_TRUE(body != NULL && len == 5 && memcmp(body, "12345", 5) == 0);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/* NUL/CTL fixtures: RFC 9110 Section 5.5 field syntax and RFC 9112 Section 6.3
 * invalid Content-Length handling. */
static const char RESP_CL_NUL[] = "HTTP/1.0 200 OK\r\n"
                                  "Content-Type: application/ocsp-response\r\n"
                                  "Content-Length: 5\x00\r\n"
                                  "\r\n"
                                  "12345";

static const char RESP_CL_NUL_MID[] = "HTTP/1.0 200 OK\r\n"
                                      "Content-Type: application/ocsp-response\r\n"
                                      "Content-Length: 5\x00" "6\r\n"
                                      "\r\n"
                                      "12345";

static const char RESP_CL_LEAD_NUL[] = "HTTP/1.0 200 OK\r\n"
                                       "Content-Type: application/ocsp-response\r\n"
                                       "Content-Length: \x00" "5\r\n"
                                       "\r\n"
                                       "12345";

static const char RESP_CT_NUL[] = "HTTP/1.0 200 OK\r\n"
                                  "Content-Type: application/ocsp-response\x00\r\n"
                                  "Content-Length: 5\r\n"
                                  "\r\n"
                                  "12345";

static const char RESP_TE_NAME_NUL[] = "HTTP/1.0 200 OK\r\n"
                                       "Content-Type: application/ocsp-response\r\n"
                                       "Transfer-Encoding\x00" "X: chunked\r\n"
                                       "Content-Length: 5\r\n"
                                       "\r\n"
                                       "12345";

static const char RESP_CL_EMPTY[] = "HTTP/1.0 200 OK\r\n"
                                    "Content-Type: application/ocsp-response\r\n"
                                    "Content-Length: \r\n"
                                    "\r\n"
                                    "12345";

static const char RESP_CT_EMPTY[] = "HTTP/1.0 200 OK\r\n"
                                    "Content-Type: \r\n"
                                    "Content-Length: 5\r\n"
                                    "\r\n"
                                    "12345";

static const char RESP_HDR_NAME_NUL[] = "HTTP/1.0 200 OK\r\n"
                                        "Content-Type: application/ocsp-response\r\n"
                                        "Content-Length\x00" "X: 5\r\n"
                                        "\r\n"
                                        "12345";

static const char RESP_STATUS_NUL[] = "HTTP/1.0 200\x00OK\r\n"
                                      "Content-Type: application/ocsp-response\r\n"
                                      "Content-Length: 5\r\n"
                                      "\r\n"
                                      "12345";

static const char RESP_CTL_VALUE[] = "HTTP/1.0 200 OK\r\n"
                                     "Content-Type: application/ocsp-response\r\n"
                                     "X-Test: \x01\r\n"
                                     "Content-Length: 5\r\n"
                                     "\r\n"
                                     "12345";

static const char RESP_HTAB_VALUE[] = "HTTP/1.0 200 OK\r\n"
                                      "Content-Type: application/ocsp-response\r\n"
                                      "X-Test: a\tb\r\n"
                                      "Content-Length: 5\r\n"
                                      "\r\n"
                                      "12345";

static const uint8_t RESP_BODY_NUL[] = "HTTP/1.0 200 OK\r\n"
                                       "Content-Type: application/ocsp-response\r\n"
                                       "Content-Length: 5\r\n"
                                       "\r\n"
                                       "\x00\x01\x02\x03\x04";

static const char RESP_CT_PARAMS_OWS[] = "HTTP/1.0 200 OK\r\n"
                                         "Content-Type: application/ocsp-response ; charset=utf-8\r\n"
                                         "Content-Length: 5\r\n"
                                         "\r\n"
                                         "12345";

static const char RESP_CT_PARAMS_TAB[] = "HTTP/1.0 200 OK\r\n"
                                         "Content-Type: application/ocsp-response\t; p1=x\r\n"
                                         "Content-Length: 5\r\n"
                                         "\r\n"
                                         "12345";

static const char RESP_CT_UPPER[] = "HTTP/1.0 200 OK\r\n"
                                    "Content-Type: Application/OCSP-Response\r\n"
                                    "Content-Length: 5\r\n"
                                    "\r\n"
                                    "12345";

/* Run one response through a fresh context and return the final code. */
static int32_t HttpTestResponseRet(const uint8_t *resp, uint32_t len, char *expectedCt)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    if (uio == NULL) {
        return BSL_MALLOC_FAIL;
    }
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    if (ctx == NULL) {
        BSL_UIO_Free(uio);
        return BSL_MALLOC_FAIL;
    }
    int32_t ret = HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0);
    if (ret == BSL_SUCCESS && expectedCt != NULL) {
        ret = HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, expectedCt, 0);
    }
    if (ret == BSL_SUCCESS) {
        HttpTestSetResponseBuf(resp, len);
        ret = HttpTestDrive(ctx, NULL, NULL, NULL);
    }
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
    return ret;
}

/**
 * @test  SDV_BSL_HTTP_CTX_TC034
 * @title  SET_EXP_CONTENT_TYPE rejects empty, OWS-padded and all-OWS values
 * @precon  nan
 * @brief
 *    1. Create a context.
 *    2. Set the expected Content-Type to "", " \t ", " text/plain" and
 *       "text/plain ".
 *    3. Clear it with NULL.
 * @expect
 *    1. The context is created successfully.
 *    2. All four values return BSL_HTTP_ERR_PARAM: the response parser strips OWS
 *       around the received value, so such an expectation could never match and
 *       every later transfer would fail with BSL_HTTP_ERR_CONTENT_TYPE.
 *    3. NULL still clears the expectation.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_CTX_TC034(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, "", 0), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, " \t ", 0), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, " text/plain", 0),
              BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, "text/plain ", 0),
              BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, NULL, 0), BSL_SUCCESS);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_EXCHANGE_TC022A
 * @title  OWS before the ';' is accepted when the expected type has no parameters
 * @precon  nan
 * @brief
 *    1. Set the expected Content-Type and drive Exchange against responses whose
 *       Content-Type is "application/ocsp-response ; charset=utf-8" and
 *       "application/ocsp-response<TAB>; p1=x".
 * @expect
 *    1. Exchange returns BSL_SUCCESS and the 5-byte body is delivered: the
 *       expected type has no parameters, so RFC 9110 Section 5.6.6 allows the
 *       OWS before the ';' to be ignored together with the parameters.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_EXCHANGE_TC022A(void)
{
    static const char *const responses[] = {RESP_CT_PARAMS_OWS, RESP_CT_PARAMS_TAB};

    for (uint32_t i = 0; i < sizeof(responses) / sizeof(responses[0]); i++) {
        HttpTestReset();
        BSL_UIO *uio = HttpTestNewUio();
        ASSERT_TRUE(uio != NULL);
        HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
        ASSERT_TRUE(ctx != NULL);
        ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, "application/ocsp-response", 0),
                  BSL_SUCCESS);
        ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0), BSL_SUCCESS);
        HttpTestSetResponse(responses[i]);
        const uint8_t *body = NULL;
        uint32_t len = 0;
        ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
        ASSERT_EQ(len, 5);
        ASSERT_TRUE(body != NULL && memcmp(body, "12345", 5) == 0);
        HITLS_HTTP_ReqCtxFree(ctx);
        BSL_UIO_Free(uio);
    }
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_EXCHANGE_TC022B
 * @title  The Content-Type comparison is case-insensitive
 * @precon  nan
 * @brief
 *    1. Set the expected Content-Type to "application/ocsp-response" and drive
 *       Exchange against a response carrying "Application/OCSP-Response".
 * @expect
 *    1. Exchange returns BSL_SUCCESS and the 5-byte body is delivered: the match is
 *       case-insensitive.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_EXCHANGE_TC022B(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, "application/ocsp-response", 0),
              BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponse(RESP_CT_UPPER);
    const uint8_t *body = NULL;
    uint32_t len = 0;
    int32_t ret = HttpTestDrive(ctx, &body, &len, NULL);
    ASSERT_EQ(ret, BSL_SUCCESS);
    ASSERT_EQ(len, 5);
    ASSERT_TRUE(body != NULL && memcmp(body, "12345", 5) == 0);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_EXCHANGE_TC042
 * @title  Close-delimited response with an empty body is accepted
 * @precon  nan
 * @brief
 *    1. Create a context and set a request body.
 *    2. Drive Exchange against a response with no Content-Length, no body bytes
 *       and an immediate EOF.
 * @expect
 *    1. The request is configured successfully.
 *    2. Exchange returns BSL_SUCCESS with a zero-length body: close-delimited
 *       framing ends at the first EOF probe.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_EXCHANGE_TC042(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0), BSL_SUCCESS);
    HttpTestSetResponse("HTTP/1.0 200 OK\r\n\r\n");
    g_httpEof = 1;
    const uint8_t *body = NULL;
    uint32_t len = 0;
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    ASSERT_EQ(len, 0);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_NUL_TC001
 * @title  NUL in a trailing Content-Length byte is rejected
 * @precon  nan
 * @brief  Drive Exchange against "Content-Length: 5<NUL>".
 * @expect Exchange returns BSL_HTTP_ERR_RESP_PARSE.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_NUL_TC001(void)
{
    ASSERT_EQ(HttpTestResponseRet((const uint8_t *)RESP_CL_NUL, sizeof(RESP_CL_NUL) - 1,
        "application/ocsp-response"), BSL_HTTP_ERR_RESP_PARSE);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_NUL_TC002
 * @title  NUL between Content-Length digits is rejected
 * @precon  nan
 * @brief  Drive Exchange against "Content-Length: 5<NUL>6".
 * @expect Exchange returns BSL_HTTP_ERR_RESP_PARSE.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_NUL_TC002(void)
{
    ASSERT_EQ(HttpTestResponseRet((const uint8_t *)RESP_CL_NUL_MID, sizeof(RESP_CL_NUL_MID) - 1,
        "application/ocsp-response"), BSL_HTTP_ERR_RESP_PARSE);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_NUL_TC003
 * @title  NUL before Content-Length digits is rejected
 * @precon  nan
 * @brief  Drive Exchange against "Content-Length: <NUL>5".
 * @expect Exchange returns BSL_HTTP_ERR_RESP_PARSE.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_NUL_TC003(void)
{
    ASSERT_EQ(HttpTestResponseRet((const uint8_t *)RESP_CL_LEAD_NUL, sizeof(RESP_CL_LEAD_NUL) - 1,
        "application/ocsp-response"), BSL_HTTP_ERR_RESP_PARSE);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_NUL_TC004
 * @title  NUL in a Content-Type value is rejected
 * @precon  nan
 * @brief  Drive Exchange against "Content-Type: application/ocsp-response<NUL>".
 * @expect Exchange returns BSL_HTTP_ERR_RESP_PARSE.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_NUL_TC004(void)
{
    ASSERT_EQ(HttpTestResponseRet((const uint8_t *)RESP_CT_NUL, sizeof(RESP_CT_NUL) - 1,
        "application/ocsp-response"), BSL_HTTP_ERR_RESP_PARSE);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_NUL_TC005
 * @title  NUL in a Transfer-Encoding field name is rejected
 * @precon  nan
 * @brief  Drive Exchange against "Transfer-Encoding<NUL>X: chunked".
 * @expect Exchange returns BSL_HTTP_ERR_RESP_PARSE.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_NUL_TC005(void)
{
    ASSERT_EQ(HttpTestResponseRet((const uint8_t *)RESP_TE_NAME_NUL, sizeof(RESP_TE_NAME_NUL) - 1,
        "application/ocsp-response"), BSL_HTTP_ERR_RESP_PARSE);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_NUL_TC006
 * @title  An empty Content-Length value is rejected
 * @precon  nan
 * @brief  Drive Exchange against "Content-Length: " with nothing after the colon.
 * @expect Exchange returns BSL_HTTP_ERR_RESP_PARSE.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_NUL_TC006(void)
{
    ASSERT_EQ(HttpTestResponseRet((const uint8_t *)RESP_CL_EMPTY, sizeof(RESP_CL_EMPTY) - 1,
        "application/ocsp-response"), BSL_HTTP_ERR_RESP_PARSE);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_NUL_TC007
 * @title  An empty Content-Type value is rejected
 * @precon  nan
 * @brief  Drive Exchange against "Content-Type: " with an expected type set.
 * @expect Exchange returns BSL_HTTP_ERR_RESP_PARSE.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_NUL_TC007(void)
{
    ASSERT_EQ(HttpTestResponseRet((const uint8_t *)RESP_CT_EMPTY, sizeof(RESP_CT_EMPTY) - 1,
        "application/ocsp-response"), BSL_HTTP_ERR_RESP_PARSE);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_NUL_TC008
 * @title  NUL in a header field name is rejected
 * @precon  nan
 * @brief  Drive Exchange against "Content-Length<NUL>X: 5".
 * @expect Exchange returns BSL_HTTP_ERR_RESP_PARSE.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_NUL_TC008(void)
{
    ASSERT_EQ(HttpTestResponseRet((const uint8_t *)RESP_HDR_NAME_NUL, sizeof(RESP_HDR_NAME_NUL) - 1,
        "application/ocsp-response"), BSL_HTTP_ERR_RESP_PARSE);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_NUL_TC009
 * @title  NUL in the status line is rejected
 * @precon  nan
 * @brief  Drive Exchange against "HTTP/1.0 200<NUL>OK".
 * @expect Exchange returns BSL_HTTP_ERR_RESP_PARSE.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_NUL_TC009(void)
{
    ASSERT_EQ(HttpTestResponseRet((const uint8_t *)RESP_STATUS_NUL, sizeof(RESP_STATUS_NUL) - 1,
        "application/ocsp-response"), BSL_HTTP_ERR_RESP_PARSE);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_NUL_TC010
 * @title  A control character in a header value is rejected
 * @precon  nan
 * @brief  Drive Exchange against "X-Test: 0x01".
 * @expect Exchange returns BSL_HTTP_ERR_RESP_PARSE.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_NUL_TC010(void)
{
    ASSERT_EQ(HttpTestResponseRet((const uint8_t *)RESP_CTL_VALUE, sizeof(RESP_CTL_VALUE) - 1,
        "application/ocsp-response"), BSL_HTTP_ERR_RESP_PARSE);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_NUL_TC011
 * @title  NUL bytes in the response body are accepted
 * @precon  nan
 * @brief  Drive Exchange against a 5-byte body 00 01 02 03 04.
 * @expect Exchange returns BSL_SUCCESS and delivers the five bytes unchanged.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_NUL_TC011(void)
{
    HttpTestReset();
    BSL_UIO *uio = HttpTestNewUio();
    ASSERT_TRUE(uio != NULL);
    HITLS_HTTP_ReqCtx *ctx = HITLS_HTTP_ReqCtxNew(uio, HITLS_HTTP_METHOD_POST, "/responder/ocsp");
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxSetReq(ctx, "application/ocsp-request", NULL, 0), BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE,
        "application/ocsp-response", 0), BSL_SUCCESS);
    HttpTestSetResponseBuf(RESP_BODY_NUL, sizeof(RESP_BODY_NUL) - 1);
    const uint8_t *body = NULL;
    uint32_t len = 0;
    ASSERT_EQ(HttpTestDrive(ctx, &body, &len, NULL), BSL_SUCCESS);
    ASSERT_EQ(len, 5);
    ASSERT_TRUE(body != NULL && memcmp(body, "\x00\x01\x02\x03\x04", 5) == 0);
    HITLS_HTTP_ReqCtxFree(ctx);
    BSL_UIO_Free(uio);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_HTTP_NUL_TC012
 * @title  HTAB in a header value is accepted
 * @precon  nan
 * @brief  Drive Exchange against "X-Test: a<TAB>b".
 * @expect Exchange returns BSL_SUCCESS.
 */
/* BEGIN_CASE */
void SDV_BSL_HTTP_NUL_TC012(void)
{
    ASSERT_EQ(HttpTestResponseRet((const uint8_t *)RESP_HTAB_VALUE, sizeof(RESP_HTAB_VALUE) - 1,
        "application/ocsp-response"), BSL_SUCCESS);
EXIT:
    return;
}
/* END_CASE */
