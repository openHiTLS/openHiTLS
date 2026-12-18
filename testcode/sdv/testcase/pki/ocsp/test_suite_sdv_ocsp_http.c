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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bsl_err.h"
#include "bsl_err_internal.h"
#include "bsl_errno.h"
#include "bsl_sal.h"
#include "bsl_uio.h"
#include "bsl_http.h"
#include "bsl_list.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_ocsp.h"
#include "hitls_pki_ocsp_http.h"
#include "hitls_pki_errno.h"
#include "crypto_test_util.h"
#include "stub_utils.h"
#include "test.h"

#define OCSP_HTTP_PATH "/responder/ocsp"
#define WIRE_CAPACITY 65536 /* Enough for the representative request and response fixtures. */

/* One unsigned SHA-256 CertID request, no nonce; reused from the request suite. */
static uint8_t g_requestDer[] = {
    0x30, 0x5e, 0x30, 0x5c, 0x30, 0x5a, 0x30, 0x58, 0x30, 0x56,
    0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    0x04, 0x20, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
    0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x04, 0x20, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55,
    0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x02, 0x01, 0x01
};
static uint8_t g_tryLater[] = {0x30, 0x03, 0x0a, 0x01, 0x03}; /* OCSP status 3: tryLater. */

static struct {
    uint8_t response[WIRE_CAPACITY];
    uint8_t sent[WIRE_CAPACITY];
    uint32_t responseLen;
    uint32_t offset;
    uint32_t sentLen;
    uint32_t reads;
    uint32_t writes;
    uint32_t flushes;
    bool busyRead;
    bool busyWrite;
    int32_t writeError;
} g_wire;
static uint32_t g_faultHits;
static uint32_t g_parseCalls;
static int64_t g_utc;

STUB_DEFINE_RET3(HITLS_HTTP_ReqCtx *, HITLS_HTTP_ReqCtxNew, BSL_UIO *, int32_t, const char *);
STUB_DEFINE_RET4(int32_t, HITLS_HTTP_ReqCtxCtrl, HITLS_HTTP_ReqCtx *, int32_t, void *, uint32_t);
STUB_DEFINE_RET3(int32_t, HITLS_OCSP_ReqGenBuff, int32_t, const HITLS_OCSP_Req *, BSL_Buffer *);
STUB_DEFINE_RET4(int32_t, HITLS_HTTP_ReqCtxSetReq, HITLS_HTTP_ReqCtx *, const char *, const uint8_t *, uint32_t);
STUB_DEFINE_RET3(int32_t, HITLS_OCSP_RespParseBuff, int32_t, const BSL_Buffer *, HITLS_OCSP_Resp **);
STUB_DEFINE_RET2(void *, BSL_SAL_Calloc, uint32_t, uint32_t);
STUB_DEFINE_RET1(int32_t, BSL_SAL_SysTimeGet, BSL_TIME *);

static int32_t WriteWire(BSL_UIO *uio, const void *buf, uint32_t len, uint32_t *written)
{
    (void)uio;
    *written = 0;
    g_wire.writes++;
    if (g_wire.writeError != BSL_SUCCESS) {
        return g_wire.writeError;
    }
    if (g_wire.busyWrite) {
        g_wire.busyWrite = false;
        return BSL_SUCCESS; /* Zero-progress write: the original TC004 input. */
    }
    if (len > sizeof(g_wire.sent) - g_wire.sentLen - 1) { /* Reserve a NUL for header searches. */
        return BSL_UIO_IO_EXCEPTION;
    }
    memcpy(g_wire.sent + g_wire.sentLen, buf, len);
    g_wire.sentLen += len;
    g_wire.sent[g_wire.sentLen] = 0;
    *written = len;
    return BSL_SUCCESS;
}

static int32_t ReadWire(BSL_UIO *uio, void *buf, uint32_t len, uint32_t *readLen)
{
    uint32_t count = g_wire.responseLen - g_wire.offset;
    (void)uio;
    g_wire.reads++;
    *readLen = 0;
    if (g_wire.busyRead) {
        g_wire.busyRead = false;
        return BSL_UIO_IO_BUSY;
    }
    if (count == 0) {
        return BSL_UIO_IO_EOF;
    }
    if (count > len) {
        count = len;
    }
    memcpy(buf, g_wire.response + g_wire.offset, count);
    g_wire.offset += count;
    *readLen = count;
    return BSL_SUCCESS;
}

static int32_t CtrlWire(BSL_UIO *uio, int32_t cmd, int32_t larg, void *parg)
{
    (void)uio;
    (void)larg;
    (void)parg;
    if (cmd == BSL_UIO_FLUSH) {
        g_wire.flushes++;
        return BSL_SUCCESS;
    }
    return BSL_UIO_FAIL;
}

/* Only the peer transport is synthetic; HTTP framing and OCSP parsing remain real. */
static bool PrepareExchange(HITLS_OCSP_Req **req, BSL_UIO **uio)
{
    BSL_UIO_Method *method = NULL;
    BSL_Buffer der = {g_requestDer, sizeof(g_requestDer)};
    bool ok = false;

    memset(&g_wire, 0, sizeof(g_wire));
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &der, req), HITLS_PKI_SUCCESS);
    method = BSL_UIO_NewMethod();
    ASSERT_TRUE(method != NULL);
    ASSERT_EQ(BSL_UIO_SetMethodType(method, BSL_UIO_TCP), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(method, BSL_UIO_WRITE_CB, WriteWire), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(method, BSL_UIO_READ_CB, ReadWire), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(method, BSL_UIO_CTRL_CB, CtrlWire), BSL_SUCCESS);
    *uio = BSL_UIO_New(method);
    ASSERT_TRUE(*uio != NULL);
    BSL_UIO_SetInit(*uio, true);
    ok = true;
EXIT:
    BSL_UIO_FreeMethod(method);
    return ok;
}

static bool SetResponse(const uint8_t *body, uint32_t len, uint32_t status, const char *extra)
{
    int headerLen;
    bool ok = false;

    headerLen = snprintf((char *)g_wire.response, sizeof(g_wire.response),
        "HTTP/1.0 %u Test\r\nContent-Type: application/ocsp-response\r\nContent-Length: %u\r\n%s%s\r\n",
        status, len, extra, extra[0] == 0 ? "" : "\r\n");
    ASSERT_TRUE(headerLen > 0 && (uint32_t)headerLen < sizeof(g_wire.response));
    ASSERT_TRUE(len <= sizeof(g_wire.response) - (uint32_t)headerLen);
    if (len != 0) {
        memcpy(g_wire.response + headerLen, body, len);
    }
    g_wire.responseLen = (uint32_t)headerLen + len;
    g_wire.offset = 0;
    ok = true;
EXIT:
    return ok;
}

static int32_t Exchange(HITLS_HTTP_ReqCtx *ctx, HITLS_OCSP_Resp **resp)
{
    int32_t ret;
    uint32_t attempt;

    for (attempt = 0; attempt < 100; attempt++) { /* Bound retries to catch a stalled state machine. */
        ret = HITLS_OCSP_HttpReqCtxExchange(ctx, resp);
        if (ret != BSL_UIO_IO_BUSY) {
            return ret;
        }
    }
    return BSL_UIO_IO_BUSY;
}

static HITLS_HTTP_ReqCtx *FailNew(BSL_UIO *uio, int32_t method, const char *path)
{
    (void)uio;
    (void)method;
    (void)path;
    g_faultHits++;
    BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
    return NULL;
}

static int32_t FailCtrl(HITLS_HTTP_ReqCtx *ctx, int32_t cmd, void *val, uint32_t len)
{
    (void)ctx;
    (void)cmd;
    (void)val;
    (void)len;
    g_faultHits++;
    BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
    return BSL_MALLOC_FAIL;
}

static int32_t FailEncode(int32_t format, const HITLS_OCSP_Req *req, BSL_Buffer *out)
{
    (void)format;
    (void)req;
    (void)out;
    g_faultHits++;
    BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
    return BSL_MALLOC_FAIL;
}

static int32_t FailSetReq(HITLS_HTTP_ReqCtx *ctx, const char *type, const uint8_t *body, uint32_t len)
{
    (void)ctx;
    (void)type;
    (void)body;
    (void)len;
    g_faultHits++;
    BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
    return BSL_MALLOC_FAIL;
}

static int32_t CountParse(int32_t format, const BSL_Buffer *der, HITLS_OCSP_Resp **resp)
{
    g_parseCalls++;
    return get_real_HITLS_OCSP_RespParseBuff()(format, der, resp);
}

static void *FailNextCalloc(uint32_t count, uint32_t size)
{
    g_faultHits++;
    STUB_RESTORE(BSL_SAL_Calloc);
    (void)count;
    (void)size;
    return NULL;
}

static int32_t FixedTime(BSL_TIME *time)
{
    return BSL_SAL_UtcTimeToDateConvert(g_utc, time);
}
static const uint8_t g_certWithOcspUrlDer[] = {
    0x30, 0x82, 0x06, 0xad, 0x30, 0x82, 0x05, 0x95, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x10, 0x0a, 0x3d, 0x6f, 0xdb, 0x62, 0xc2, 0x81, 0xa3, 0xf1,
    0xe6, 0x0b, 0x18, 0x69, 0x20, 0xe5, 0x28, 0x30, 0x0d, 0x06, 0x09, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x60,
    0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55,
    0x53, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x0c,
    0x44, 0x69, 0x67, 0x69, 0x43, 0x65, 0x72, 0x74, 0x20, 0x49, 0x6e, 0x63,
    0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x13, 0x10, 0x77,
    0x77, 0x77, 0x2e, 0x64, 0x69, 0x67, 0x69, 0x63, 0x65, 0x72, 0x74, 0x2e,
    0x63, 0x6f, 0x6d, 0x31, 0x1f, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x13, 0x16, 0x47, 0x65, 0x6f, 0x54, 0x72, 0x75, 0x73, 0x74, 0x20, 0x54,
    0x4c, 0x53, 0x20, 0x52, 0x53, 0x41, 0x20, 0x43, 0x41, 0x20, 0x47, 0x31,
    0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x37, 0x32, 0x34, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x32, 0x37, 0x30, 0x32, 0x30,
    0x37, 0x32, 0x33, 0x35, 0x39, 0x35, 0x39, 0x5a, 0x30, 0x1a, 0x31, 0x18,
    0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x2a, 0x2e, 0x6f,
    0x70, 0x65, 0x6e, 0x68, 0x69, 0x74, 0x6c, 0x73, 0x2e, 0x6e, 0x65, 0x74,
    0x30, 0x82, 0x01, 0xa2, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
    0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x8f, 0x00,
    0x30, 0x82, 0x01, 0x8a, 0x02, 0x82, 0x01, 0x81, 0x00, 0x91, 0x92, 0xf1,
    0xf4, 0xdf, 0x20, 0x10, 0x25, 0xce, 0x35, 0x5d, 0x60, 0x96, 0x1d, 0xed,
    0xd5, 0xb7, 0x29, 0x9c, 0x4a, 0x4d, 0xd9, 0xcd, 0x49, 0xa7, 0x2c, 0xd3,
    0x02, 0x71, 0x17, 0x43, 0x22, 0x80, 0x63, 0x94, 0x3d, 0x29, 0xf9, 0xe4,
    0xf7, 0xe1, 0xc4, 0xce, 0x5f, 0x16, 0xfb, 0xe2, 0x40, 0x27, 0x8f, 0xcb,
    0xe5, 0x26, 0xe2, 0x88, 0x8c, 0xb4, 0x76, 0x70, 0xec, 0xb4, 0x91, 0xd9,
    0x1c, 0x02, 0x2e, 0x17, 0x4e, 0xc2, 0xe8, 0xfe, 0x1c, 0xa7, 0x2c, 0x13,
    0x03, 0x03, 0xcf, 0x7e, 0x05, 0xe0, 0x51, 0xe8, 0x6a, 0xae, 0x72, 0x28,
    0x2e, 0x41, 0xd7, 0xf5, 0x1a, 0x3c, 0x97, 0xd8, 0x14, 0x91, 0xa7, 0x54,
    0xa6, 0x26, 0xd8, 0xbb, 0x8d, 0xfd, 0x51, 0x0d, 0xac, 0x6c, 0x00, 0x4d,
    0x83, 0xf0, 0xee, 0x4a, 0x8f, 0x37, 0xb2, 0x6a, 0xed, 0xaf, 0xb2, 0xcf,
    0x6f, 0x4b, 0xa1, 0xa3, 0xca, 0x19, 0x77, 0xcc, 0x6c, 0xdd, 0x04, 0xa5,
    0x80, 0x93, 0x5d, 0xc4, 0x80, 0x85, 0xfc, 0x94, 0x8b, 0x1c, 0x20, 0xaf,
    0x5c, 0xce, 0xeb, 0xb9, 0x32, 0xf0, 0xc2, 0x23, 0xb9, 0xd7, 0xdc, 0xa4,
    0x94, 0x84, 0x44, 0x4b, 0xdd, 0xe8, 0xf5, 0xc5, 0x85, 0x1c, 0x2d, 0xe7,
    0xf8, 0x63, 0xde, 0x46, 0xc9, 0xd3, 0x81, 0x39, 0xe7, 0x18, 0x33, 0x54,
    0x37, 0xed, 0x7c, 0x15, 0xea, 0x85, 0x16, 0xf7, 0x7a, 0x24, 0x38, 0x13,
    0x8f, 0xc7, 0x02, 0x81, 0xfc, 0x9a, 0x93, 0x62, 0x9b, 0xd0, 0x8a, 0x2a,
    0xbf, 0xb9, 0x71, 0x4e, 0x58, 0x9e, 0x94, 0xa1, 0xf7, 0x7c, 0xf9, 0x1e,
    0x48, 0x36, 0xaa, 0x30, 0xec, 0x40, 0x09, 0x5d, 0x49, 0x8d, 0x6e, 0x85,
    0x3f, 0xfa, 0xb2, 0x11, 0x3e, 0x86, 0x8a, 0x0b, 0x02, 0x8b, 0xfe, 0xec,
    0x5a, 0x73, 0xe4, 0xf4, 0xab, 0xb5, 0x2d, 0x93, 0xca, 0x24, 0x1f, 0x14,
    0x8e, 0x1f, 0x86, 0x81, 0x6f, 0xa0, 0x8c, 0x33, 0xee, 0x0d, 0xdd, 0x21,
    0x41, 0xdc, 0x82, 0x69, 0x59, 0x0b, 0x8f, 0xb6, 0x0f, 0x04, 0x04, 0xdc,
    0x98, 0xf3, 0xce, 0x5c, 0x5d, 0x68, 0xcb, 0x7d, 0x2c, 0x59, 0x2b, 0x08,
    0x2d, 0x19, 0x32, 0x64, 0x1e, 0xb0, 0x71, 0xeb, 0x5f, 0x64, 0xd2, 0xcc,
    0x86, 0xb7, 0xbe, 0x6f, 0xc6, 0x98, 0x25, 0x16, 0xef, 0x2a, 0x91, 0xfd,
    0x0c, 0xa8, 0x0d, 0xc5, 0xcf, 0x98, 0x06, 0x5b, 0x44, 0x7e, 0xbf, 0xa1,
    0xbf, 0xae, 0xd6, 0xa0, 0xf4, 0x65, 0xcb, 0x88, 0xcc, 0x71, 0x33, 0xe2,
    0xbe, 0xd0, 0x89, 0x07, 0x6e, 0xcd, 0x49, 0xf6, 0xbf, 0x7c, 0xab, 0x77,
    0xcb, 0x16, 0x59, 0x99, 0x9c, 0x04, 0x86, 0x4f, 0x00, 0x52, 0xb0, 0x79,
    0xb1, 0x7d, 0xa8, 0xb7, 0xa1, 0x82, 0x1a, 0xa7, 0xd5, 0x08, 0x60, 0x83,
    0x87, 0xe4, 0x09, 0x72, 0xab, 0x3f, 0xb2, 0x8c, 0x5b, 0x02, 0x03, 0x01,
    0x00, 0x01, 0xa3, 0x82, 0x03, 0x27, 0x30, 0x82, 0x03, 0x23, 0x30, 0x1f,
    0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x94,
    0x4f, 0xd4, 0x5d, 0x8b, 0xe4, 0xa4, 0xe2, 0xa6, 0x80, 0xfe, 0xfd, 0xd8,
    0xf9, 0x00, 0xef, 0xa3, 0xbe, 0x02, 0x57, 0x30, 0x1d, 0x06, 0x03, 0x55,
    0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xcc, 0x3e, 0x89, 0x90, 0xdb, 0x75,
    0xbf, 0x53, 0x28, 0x84, 0x3d, 0x56, 0xf4, 0x6c, 0xb4, 0x32, 0x9e, 0x44,
    0xb1, 0x6e, 0x30, 0x29, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x22, 0x30,
    0x20, 0x82, 0x0f, 0x2a, 0x2e, 0x6f, 0x70, 0x65, 0x6e, 0x68, 0x69, 0x74,
    0x6c, 0x73, 0x2e, 0x6e, 0x65, 0x74, 0x82, 0x0d, 0x6f, 0x70, 0x65, 0x6e,
    0x68, 0x69, 0x74, 0x6c, 0x73, 0x2e, 0x6e, 0x65, 0x74, 0x30, 0x3e, 0x06,
    0x03, 0x55, 0x1d, 0x20, 0x04, 0x37, 0x30, 0x35, 0x30, 0x33, 0x06, 0x06,
    0x67, 0x81, 0x0c, 0x01, 0x02, 0x01, 0x30, 0x29, 0x30, 0x27, 0x06, 0x08,
    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01, 0x16, 0x1b, 0x68, 0x74,
    0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x77, 0x77, 0x77, 0x2e, 0x64, 0x69, 0x67,
    0x69, 0x63, 0x65, 0x72, 0x74, 0x2e, 0x63, 0x6f, 0x6d, 0x2f, 0x43, 0x50,
    0x53, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04,
    0x04, 0x03, 0x02, 0x05, 0xa0, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x25,
    0x04, 0x16, 0x30, 0x14, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
    0x03, 0x01, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02,
    0x30, 0x3f, 0x06, 0x03, 0x55, 0x1d, 0x1f, 0x04, 0x38, 0x30, 0x36, 0x30,
    0x34, 0xa0, 0x32, 0xa0, 0x30, 0x86, 0x2e, 0x68, 0x74, 0x74, 0x70, 0x3a,
    0x2f, 0x2f, 0x63, 0x64, 0x70, 0x2e, 0x67, 0x65, 0x6f, 0x74, 0x72, 0x75,
    0x73, 0x74, 0x2e, 0x63, 0x6f, 0x6d, 0x2f, 0x47, 0x65, 0x6f, 0x54, 0x72,
    0x75, 0x73, 0x74, 0x54, 0x4c, 0x53, 0x52, 0x53, 0x41, 0x43, 0x41, 0x47,
    0x31, 0x2e, 0x63, 0x72, 0x6c, 0x30, 0x76, 0x06, 0x08, 0x2b, 0x06, 0x01,
    0x05, 0x05, 0x07, 0x01, 0x01, 0x04, 0x6a, 0x30, 0x68, 0x30, 0x26, 0x06,
    0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x86, 0x1a, 0x68,
    0x74, 0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x73, 0x74, 0x61, 0x74, 0x75, 0x73,
    0x2e, 0x67, 0x65, 0x6f, 0x74, 0x72, 0x75, 0x73, 0x74, 0x2e, 0x63, 0x6f,
    0x6d, 0x30, 0x3e, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30,
    0x02, 0x86, 0x32, 0x68, 0x74, 0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x63, 0x61,
    0x63, 0x65, 0x72, 0x74, 0x73, 0x2e, 0x67, 0x65, 0x6f, 0x74, 0x72, 0x75,
    0x73, 0x74, 0x2e, 0x63, 0x6f, 0x6d, 0x2f, 0x47, 0x65, 0x6f, 0x54, 0x72,
    0x75, 0x73, 0x74, 0x54, 0x4c, 0x53, 0x52, 0x53, 0x41, 0x43, 0x41, 0x47,
    0x31, 0x2e, 0x63, 0x72, 0x74, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13,
    0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x82, 0x01, 0x7e, 0x06,
    0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02, 0x04,
    0x82, 0x01, 0x6e, 0x04, 0x82, 0x01, 0x6a, 0x01, 0x68, 0x00, 0x77, 0x00,
    0x4c, 0x63, 0xdc, 0x98, 0xe5, 0x9c, 0x1d, 0xab, 0x88, 0xf6, 0x1e, 0x8a,
    0x3d, 0xde, 0xae, 0x8f, 0xab, 0x44, 0xa3, 0x37, 0x7b, 0x5f, 0x9b, 0x94,
    0xc3, 0xfb, 0xa1, 0x9c, 0xfc, 0xc1, 0xbe, 0x26, 0x00, 0x00, 0x01, 0x9f,
    0x91, 0xe4, 0x84, 0x53, 0x00, 0x00, 0x04, 0x03, 0x00, 0x48, 0x30, 0x46,
    0x02, 0x21, 0x00, 0xbc, 0x34, 0x71, 0xf2, 0x65, 0x02, 0xf6, 0x66, 0xe2,
    0x8c, 0x4a, 0x53, 0x4f, 0x32, 0x27, 0x78, 0x30, 0x37, 0xca, 0x5a, 0xc7,
    0xb9, 0xab, 0xde, 0x5e, 0x98, 0xd3, 0x34, 0x03, 0x65, 0xb1, 0xc1, 0x02,
    0x21, 0x00, 0xb6, 0x8f, 0x09, 0x14, 0x94, 0xfc, 0x38, 0x1f, 0x2b, 0xf9,
    0xad, 0xa1, 0x5a, 0x18, 0xa8, 0x9e, 0x4d, 0x15, 0x35, 0x65, 0xe5, 0xe6,
    0x05, 0xd9, 0xad, 0x0b, 0xf2, 0xae, 0x49, 0xac, 0xab, 0x51, 0x00, 0x75,
    0x00, 0xd6, 0xd5, 0x8d, 0xa9, 0xd0, 0x17, 0x53, 0xf3, 0x6a, 0x4a, 0xa0,
    0xc7, 0x57, 0x49, 0x02, 0xaf, 0xeb, 0xc7, 0xdc, 0x2c, 0xd3, 0x8c, 0xd9,
    0xf7, 0x64, 0xc8, 0x0c, 0x89, 0x19, 0x1e, 0x9f, 0x02, 0x00, 0x00, 0x01,
    0x9f, 0x91, 0xe4, 0x84, 0x6f, 0x00, 0x00, 0x04, 0x03, 0x00, 0x46, 0x30,
    0x44, 0x02, 0x20, 0x1b, 0x5d, 0x4b, 0x58, 0x07, 0x15, 0x8c, 0x5e, 0x15,
    0xc8, 0x34, 0xb7, 0xbd, 0x61, 0xf8, 0x4a, 0xce, 0xac, 0x89, 0x6b, 0xba,
    0xfd, 0x6e, 0x66, 0x0c, 0x21, 0x8e, 0x6e, 0x68, 0x98, 0xdc, 0x98, 0x02,
    0x20, 0x75, 0x5d, 0x17, 0xb4, 0x2e, 0x5d, 0x4b, 0x7d, 0x40, 0x3e, 0xf4,
    0x5d, 0xe9, 0x60, 0xd1, 0x28, 0x03, 0xc2, 0xd2, 0x7c, 0x50, 0xbf, 0x6c,
    0x68, 0xdc, 0xc9, 0xb2, 0xdb, 0x9e, 0xf1, 0x79, 0xfd, 0x00, 0x76, 0x00,
    0x44, 0xc2, 0xbd, 0x0c, 0xe9, 0x14, 0x0e, 0x64, 0xa5, 0xc9, 0x4a, 0x01,
    0x93, 0x0a, 0x5a, 0xa1, 0xbb, 0x35, 0x97, 0x0e, 0x00, 0xee, 0x11, 0x16,
    0x89, 0x68, 0x2a, 0x1c, 0x44, 0xd7, 0xb5, 0x66, 0x00, 0x00, 0x01, 0x9f,
    0x91, 0xe4, 0x84, 0x8c, 0x00, 0x00, 0x04, 0x03, 0x00, 0x47, 0x30, 0x45,
    0x02, 0x20, 0x49, 0x15, 0x11, 0x89, 0xea, 0xa7, 0x14, 0xf9, 0x0c, 0x46,
    0x37, 0x42, 0xee, 0x6e, 0xcb, 0xb0, 0x1a, 0x8f, 0xe4, 0x11, 0x0e, 0x53,
    0x50, 0x6c, 0xaa, 0x7c, 0x0c, 0xd2, 0x14, 0x85, 0x4e, 0xd8, 0x02, 0x21,
    0x00, 0x9a, 0xb5, 0x1a, 0x04, 0x8b, 0xa3, 0x69, 0x4c, 0xdb, 0x10, 0xcd,
    0xcf, 0xc0, 0x07, 0x84, 0xa3, 0x72, 0x90, 0x69, 0x1c, 0xbe, 0x03, 0xa3,
    0x3d, 0xfa, 0x7b, 0xbe, 0x51, 0xe2, 0x9d, 0x59, 0x44, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    0x03, 0x82, 0x01, 0x01, 0x00, 0x86, 0xc8, 0xf6, 0xb0, 0x3d, 0xf1, 0xbe,
    0x61, 0xc3, 0xf1, 0x1a, 0x6c, 0xee, 0x16, 0xa2, 0x07, 0x2f, 0x1d, 0x2a,
    0x8e, 0xb7, 0x0b, 0x1d, 0x7e, 0x61, 0xad, 0x3d, 0xca, 0xd0, 0x84, 0x6c,
    0xc3, 0xbf, 0x86, 0xc6, 0x36, 0x7d, 0xa9, 0xc0, 0x17, 0x1b, 0x8f, 0xf8,
    0xbb, 0xda, 0x6c, 0xe9, 0x63, 0x6f, 0x24, 0xdd, 0x88, 0x2e, 0x49, 0x2f,
    0x72, 0x9b, 0x51, 0xf9, 0xff, 0x08, 0x4b, 0xb0, 0x4c, 0x2e, 0x3f, 0x1e,
    0xad, 0xee, 0x90, 0x99, 0x9f, 0x73, 0x92, 0x9b, 0xaa, 0x96, 0xc2, 0xff,
    0xb2, 0x11, 0xfd, 0x3c, 0xf5, 0xd8, 0x65, 0x96, 0x77, 0x5f, 0x25, 0x3c,
    0x54, 0x9c, 0x21, 0x85, 0xc1, 0xd4, 0x9a, 0xd3, 0x0d, 0x2c, 0x84, 0x34,
    0x4f, 0x34, 0x57, 0x0c, 0x69, 0x45, 0x03, 0xc5, 0xfb, 0x15, 0x97, 0xab,
    0x13, 0xe8, 0x4d, 0xe4, 0x31, 0x6a, 0x20, 0x4c, 0x95, 0xbc, 0x20, 0xeb,
    0xfd, 0xd7, 0x81, 0x85, 0xa8, 0x5c, 0x67, 0xc1, 0xc4, 0xf1, 0x64, 0xec,
    0x07, 0x41, 0xbb, 0x47, 0x2a, 0x31, 0xe1, 0xf9, 0x8f, 0xb7, 0x59, 0x31,
    0xe7, 0xe1, 0xd8, 0x41, 0x84, 0x88, 0xfe, 0xe3, 0x00, 0xd9, 0x4c, 0x3b,
    0x2f, 0x0d, 0x7c, 0xd6, 0xc9, 0xa9, 0x0b, 0x97, 0x7e, 0xf5, 0xeb, 0x1b,
    0xdc, 0x3d, 0xc4, 0xa8, 0x59, 0xbf, 0x68, 0x62, 0x41, 0xa3, 0x14, 0x49,
    0x66, 0xa4, 0x1a, 0x56, 0xd0, 0xd9, 0x66, 0xea, 0x7e, 0x23, 0x27, 0x28,
    0x22, 0x71, 0x10, 0xea, 0xf5, 0x28, 0xd6, 0xa8, 0x7b, 0x77, 0x07, 0xc0,
    0x3a, 0x29, 0xd8, 0x77, 0xf5, 0x7e, 0xe4, 0x1c, 0xe3, 0x63, 0x12, 0x6a,
    0x11, 0x20, 0x89, 0xdd, 0x71, 0x14, 0x9f, 0x3d, 0x99, 0xfb, 0xbd, 0xa9,
    0xc5, 0xec, 0x69, 0x11, 0x34, 0xa8, 0x1a, 0x8c, 0xf5, 0x7d, 0x1c, 0xc7,
    0x26, 0x67, 0x8d, 0x57, 0x36, 0xaa, 0xbd, 0x1d, 0x88,
};

static void BslBufferFree(void *value)
{
    if (value != NULL) {
        BSL_Buffer *buff = (BSL_Buffer *)value;
        BSL_SAL_Free(buff->data);
        BSL_SAL_Free(buff);
    }
}

/* Parse an absolute HTTP(S) URL into host (authority without port), port and path.
 * Only "http://" / "https://" schemes are accepted; the port defaults to 80/443 and
 * a missing path defaults to "/". Returns HITLS_PKI_SUCCESS on success. */
static int32_t OcspHttpParseUrl(const char *url, char *host, uint32_t hostCap, uint16_t *port, char *path,
                                uint32_t pathCap)
{
    if (url == NULL || host == NULL || port == NULL || path == NULL) {
        return HITLS_OCSP_ERR_NULL_POINTER;
    }
    const char *p;
    if (strncmp(url, "http://", 7) == 0) {
        *port = 80;
        p = url + 7;
    } else if (strncmp(url, "https://", 8) == 0) {
        *port = 443;
        p = url + 8;
    } else {
        return HITLS_OCSP_ERR_INVALID_PARAM;
    }
    const char *q = p;
    while (*q != '\0' && *q != ':' && *q != '/') {
        q++;
    }
    size_t hostLen = (size_t)(q - p);
    if (hostLen == 0 || hostLen >= hostCap) {
        return HITLS_OCSP_ERR_INVALID_PARAM;
    }
    (void)memcpy(host, p, hostLen);
    host[hostLen] = '\0';
    if (*q == ':') {
        const char *portStart = q + 1;
        const char *r = portStart;
        while (*r != '\0' && *r != '/') {
            r++;
        }
        size_t portLen = (size_t)(r - portStart);
        if (portLen == 0 || portLen >= 8) {
            return HITLS_OCSP_ERR_INVALID_PARAM;
        }
        char portBuf[8];
        (void)memcpy(portBuf, portStart, portLen);
        portBuf[portLen] = '\0';
        int pv = atoi(portBuf);
        if (pv <= 0 || pv > 65535) {
            return HITLS_OCSP_ERR_INVALID_PARAM;
        }
        *port = (uint16_t)pv;
        q = r;
    }
    if (*q == '/') {
        size_t pathLen = strlen(q);
        if (pathLen >= pathCap) {
            return HITLS_OCSP_ERR_INVALID_PARAM;
        }
        (void)memcpy(path, q, pathLen);
        path[pathLen] = '\0';
    } else {
        (void)memcpy(path, "/", 2);
    }
    return HITLS_PKI_SUCCESS;
}

/* Mock hostname resolver: the hermetic suite must not hit the real DNS, so the
 * well-known test hostnames map to fixed addresses (the stub UIO never connects
 * anywhere). */
typedef struct {
    const char *name;
    uint8_t ip[16];
    uint32_t ipLen;
} OcspHttpHostEntry;

static const OcspHttpHostEntry g_ocspHttpHosts[] = {
    {"status.geotrust.com", {10, 1, 2, 3}, 4},
    {"ocsp.example.org", {10, 1, 2, 4}, 4},
};

static int32_t OcspHttpHostToIp(const char *host, uint8_t ip[16], uint32_t *ipLen)
{
    if (host == NULL || ip == NULL || ipLen == NULL) {
        return HITLS_OCSP_ERR_NULL_POINTER;
    }
    for (size_t i = 0; i < sizeof(g_ocspHttpHosts) / sizeof(g_ocspHttpHosts[0]); i++) {
        if (strcmp(g_ocspHttpHosts[i].name, host) == 0) {
            (void)memcpy(ip, g_ocspHttpHosts[i].ip, g_ocspHttpHosts[i].ipLen);
            *ipLen = g_ocspHttpHosts[i].ipLen;
            return HITLS_PKI_SUCCESS;
        }
    }
    return HITLS_OCSP_ERR_INVALID_PARAM;
}

/* END_HEADER */

/**
 * @test SDV_OCSP_HTTP_TC003
 * @brief Preserve request snapshots and parse normal, revoked, expired or bad-signature responses.
 * @expect Exact POST and response DER; transport parsing does not make a trust decision.
 */
/* BEGIN_CASE */
void SDV_OCSP_HTTP_TC003(Hex *der, char *expires, int expectedStatus)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    HITLS_OCSP_Resp *resp = NULL;
    BSL_UIO *uio = NULL;
    BSL_Buffer expected = {0}, encoded = {0};
    uint8_t nonce[32]; /* 32 bytes of FF replace the originally absent nonce. */
    char lengthHeader[64];
    char *body = NULL;
    int32_t status = -1;
    int headerLen;

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, req, &expected), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(SetResponse(der->x, der->len, 200, expires));
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, req);
    ASSERT_TRUE(ctx != NULL);

    memset(nonce, 0xff, sizeof(nonce));
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, nonce, sizeof(nonce)), HITLS_PKI_SUCCESS);
    HITLS_OCSP_ReqFree(req);
    req = NULL;
    ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, "Host", "ocsp.test"), BSL_SUCCESS);
    ASSERT_EQ(Exchange(ctx, &resp), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(resp != NULL);

    ASSERT_TRUE(strncmp((char *)g_wire.sent, "POST /responder/ocsp HTTP/1.0\r\n",
        strlen("POST /responder/ocsp HTTP/1.0\r\n")) == 0);
    ASSERT_TRUE(strstr((char *)g_wire.sent, "\r\nHost: ocsp.test\r\n") != NULL);
    ASSERT_TRUE(strstr((char *)g_wire.sent, "\r\nContent-Type: application/ocsp-request\r\n") != NULL);
    headerLen = snprintf(lengthHeader, sizeof(lengthHeader), "\r\nContent-Length: %u\r\n", expected.dataLen);
    ASSERT_TRUE(headerLen > 0 && (uint32_t)headerLen < sizeof(lengthHeader));
    ASSERT_TRUE(strstr((char *)g_wire.sent, lengthHeader) != NULL);
    body = strstr((char *)g_wire.sent, "\r\n\r\n");
    ASSERT_TRUE(body != NULL);
    body += strlen("\r\n\r\n");
    ASSERT_COMPARE("request body", body, g_wire.sentLen - (uint32_t)(body - (char *)g_wire.sent),
        expected.data, expected.dataLen);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_STATUS, &status, sizeof(status)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(status, expectedStatus);
    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, resp, &encoded), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("unchanged OCSP body", encoded.data, encoded.dataLen, der->x, der->len);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_SAL_Free(expected.data);
    BSL_SAL_Free(encoded.data);
    HITLS_OCSP_RespFree(resp);
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_OCSP_HTTP_TC002
 * @brief Reject each NULL constructor argument.
 * @expect NULL output and NULL_POINTER.
 */
/* BEGIN_CASE */
void SDV_OCSP_HTTP_TC002(void)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    BSL_UIO *uio = NULL;

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ctx = HITLS_OCSP_HttpReqCtxNew(NULL, OCSP_HTTP_PATH, req);
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_NULL_POINTER);

    ctx = HITLS_OCSP_HttpReqCtxNew(uio, NULL, req);
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_NULL_POINTER);

    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, NULL);
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_NULL_POINTER);
EXIT:
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_HTTP_CTX_CREATE_TC002
 * @brief Inject failures at the four constructor stages.
 * @expect The selected stage is hit; construction returns NULL with MALLOC_FAIL.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_HTTP_CTX_CREATE_TC002(int stage)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    BSL_UIO *uio = NULL;

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    g_faultHits = 0;
    switch (stage) {
        case 0: STUB_REPLACE(HITLS_HTTP_ReqCtxNew, FailNew); break;
        case 1: STUB_REPLACE(HITLS_HTTP_ReqCtxCtrl, FailCtrl); break;
        case 2: STUB_REPLACE(HITLS_OCSP_ReqGenBuff, FailEncode); break;
        case 3: STUB_REPLACE(HITLS_HTTP_ReqCtxSetReq, FailSetReq); break;
        default: ASSERT_TRUE(false);
    }
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, req);
    ASSERT_EQ(g_faultHits, 1);
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_MALLOC_FAIL);

EXIT:
    STUB_RESTORE(HITLS_HTTP_ReqCtxNew);
    STUB_RESTORE(HITLS_HTTP_ReqCtxCtrl);
    STUB_RESTORE(HITLS_OCSP_ReqGenBuff);
    STUB_RESTORE(HITLS_HTTP_ReqCtxSetReq);
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_OCSP_HTTP_TC004
 * @brief A stalled write or busy read clears output without freeing the previous response.
 * @expect The same exchange succeeds on retry and the old object remains valid.
 */
/* BEGIN_CASE */
void SDV_OCSP_HTTP_TC004(int busyRead)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    HITLS_OCSP_Resp *old = NULL, *resp = NULL;
    BSL_UIO *uio = NULL;
    int32_t status = -1;

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ASSERT_TRUE(SetResponse(g_tryLater, sizeof(g_tryLater), 200, ""));
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, req);
    ASSERT_TRUE(ctx != NULL);
    old = HITLS_OCSP_RespNew(HITLS_OCSP_RESP_STATUS_TRY_LATER, NULL);
    ASSERT_TRUE(old != NULL);
    resp = old;
    g_wire.busyRead = busyRead != 0;
    g_wire.busyWrite = busyRead == 0;
    ASSERT_EQ(HITLS_OCSP_HttpReqCtxExchange(ctx, &resp), BSL_UIO_IO_BUSY);
    ASSERT_TRUE(resp == NULL);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(old, HITLS_OCSP_RESP_GET_STATUS, &status, sizeof(status)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(status, HITLS_OCSP_RESP_STATUS_TRY_LATER);
    BSL_ERR_ClearError();

    ASSERT_EQ(Exchange(ctx, &resp), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(resp != NULL);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_STATUS, &status, sizeof(status)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(status, HITLS_OCSP_RESP_STATUS_TRY_LATER);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    if (resp != old) {
        HITLS_OCSP_RespFree(resp);
    }
    HITLS_OCSP_RespFree(old);
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_OCSP_HTTP_TC006
 * @brief NULL entry arguments leave an existing response untouched.
 * @expect Exact NULL_POINTER errors and a usable caller-owned response.
 */
/* BEGIN_CASE */
void SDV_OCSP_HTTP_TC006(void)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    HITLS_OCSP_Resp *old = NULL, *resp = NULL;
    BSL_UIO *uio = NULL;
    int32_t status = -1;

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, req);
    ASSERT_TRUE(ctx != NULL);
    old = HITLS_OCSP_RespNew(HITLS_OCSP_RESP_STATUS_TRY_LATER, NULL);
    ASSERT_TRUE(old != NULL);
    resp = old;
    ASSERT_EQ(HITLS_OCSP_HttpReqCtxExchange(NULL, &resp), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_TRUE(resp == old);
    ASSERT_EQ(HITLS_OCSP_HttpReqCtxExchange(ctx, NULL), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(old, HITLS_OCSP_RESP_GET_STATUS, &status, sizeof(status)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(status, HITLS_OCSP_RESP_STATUS_TRY_LATER);
EXIT:
    if (resp != old) {
        HITLS_OCSP_RespFree(resp);
    }
    HITLS_OCSP_RespFree(old);
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_OCSP_HTTP_TC007
 * @brief Reparse cached HTTP data into independently owned responses.
 * @expect No extra I/O; responses and caller UIO survive context destruction.
 */
/* BEGIN_CASE */
void SDV_OCSP_HTTP_TC007(void)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    HITLS_OCSP_Resp *first = NULL, *second = NULL;
    BSL_UIO *uio = NULL;
    BSL_Buffer a = {0}, b = {0};
    uint32_t reads, writes, flushes, written = 0;
    uint8_t byte = 0x41; /* ASCII A: transport ownership probe. */

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ASSERT_TRUE(SetResponse(g_tryLater, sizeof(g_tryLater), 200, ""));
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, req);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(Exchange(ctx, &first), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(first != NULL);
    reads = g_wire.reads;
    writes = g_wire.writes;
    flushes = g_wire.flushes;
    ASSERT_EQ(HITLS_OCSP_HttpReqCtxExchange(ctx, &second), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(second != NULL && second != first);
    ASSERT_EQ(g_wire.reads, reads);
    ASSERT_EQ(g_wire.writes, writes);
    ASSERT_EQ(g_wire.flushes, flushes);

    HITLS_OCSP_HttpReqCtxFree(ctx);
    ctx = NULL;
    HITLS_OCSP_HttpReqCtxFree(NULL);
    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, first, &a), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("first response", a.data, a.dataLen, g_tryLater, sizeof(g_tryLater));
    HITLS_OCSP_RespFree(first);
    first = NULL;
    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, second, &b), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("second response", b.data, b.dataLen, g_tryLater, sizeof(g_tryLater));
    ASSERT_EQ(BSL_UIO_Write(uio, &byte, sizeof(byte), &written), BSL_SUCCESS);
    ASSERT_EQ(written, sizeof(byte));
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    if (second != first) {
        HITLS_OCSP_RespFree(second);
    }
    HITLS_OCSP_RespFree(first);
    BSL_SAL_Free(a.data);
    BSL_SAL_Free(b.data);
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_OCSP_HTTP_TC014
 * @brief Map a non-200 HTTP status before invoking the OCSP parser.
 * @expect BSL_HTTP_ERR_RESP_STATUS, NULL output, status 400 and zero parser calls.
 */
/* BEGIN_CASE */
void SDV_OCSP_HTTP_TC014(Hex *response)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    HITLS_OCSP_Resp *resp = NULL;
    BSL_UIO *uio = NULL;
    uint32_t status = 0;

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ASSERT_TRUE(response->len <= sizeof(g_wire.response));
    memcpy(g_wire.response, response->x, response->len);
    g_wire.responseLen = response->len;
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, req);
    ASSERT_TRUE(ctx != NULL);
    g_parseCalls = 0;
    STUB_REPLACE(HITLS_OCSP_RespParseBuff, CountParse);
    ASSERT_EQ(Exchange(ctx, &resp), BSL_HTTP_ERR_RESP_STATUS);
    ASSERT_TRUE(resp == NULL);
    ASSERT_EQ(g_parseCalls, 0);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_RESP_STATUS, &status, sizeof(status)), BSL_SUCCESS);
    ASSERT_EQ(status, 400);
EXIT:
    STUB_RESTORE(HITLS_OCSP_RespParseBuff);
    HITLS_OCSP_RespFree(resp);
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_OCSP_HTTP_TC013
 * @brief Advance the controlled clock to the ten-second HTTP deadline.
 * @expect The adapter propagates TIMEOUT with NULL output.
 */
/* BEGIN_CASE */
void SDV_OCSP_HTTP_TC013(void)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    HITLS_OCSP_Resp *resp = NULL;
    BSL_UIO *uio = NULL;
    uint32_t timeout = 10; /* Deadline is ten seconds after setting the timeout. */

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, req);
    ASSERT_TRUE(ctx != NULL);
    g_utc = 1000; /* Arbitrary fixed UTC second. */
    STUB_REPLACE(BSL_SAL_SysTimeGet, FixedTime);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_TIMEOUT, &timeout, sizeof(timeout)), BSL_SUCCESS);
    g_utc = 1010; /* Exactly the configured deadline. */
    ASSERT_EQ(HITLS_OCSP_HttpReqCtxExchange(ctx, &resp), BSL_HTTP_ERR_TIMEOUT);
    ASSERT_TRUE(resp == NULL);
EXIT:
    STUB_RESTORE(BSL_SAL_SysTimeGet);
    HITLS_OCSP_RespFree(resp);
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_OCSP_HTTP_TC012
 * @brief Reject short bodies, malformed outer DER, length mismatches and an invalid OCSP status tag.
 * @expect The data-specific error and NULL output through the public adapter.
 */
/* BEGIN_CASE */
void SDV_OCSP_HTTP_TC012(Hex *der, int expected, int parseCalls)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    HITLS_OCSP_Resp *resp = NULL;
    BSL_UIO *uio = NULL;

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ASSERT_TRUE(SetResponse(der->x, der->len, 200, ""));
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, req);
    ASSERT_TRUE(ctx != NULL);
    g_parseCalls = 0;
    STUB_REPLACE(HITLS_OCSP_RespParseBuff, CountParse);
    ASSERT_EQ(Exchange(ctx, &resp), expected);
    ASSERT_TRUE(resp == NULL);
    ASSERT_EQ(g_parseCalls, parseCalls);
EXIT:
    STUB_RESTORE(HITLS_OCSP_RespParseBuff);
    HITLS_OCSP_RespFree(resp);
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */


/**
 * @test SDV_PKI_OCSP_HTTP_PARSE_RETRY_TC001
 * @brief Fail the next response allocation after the real HTTP exchange has completed.
 * @expect MALLOC_FAIL followed by successful parsing of the same cached body without additional I/O.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_HTTP_PARSE_RETRY_TC001(void)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_HTTP_ReqCtx *ctx = NULL;
    HITLS_OCSP_Resp *resp = NULL;
    BSL_UIO *uio = NULL;
    const uint8_t *body = NULL;
    uint32_t len = 0, reads, writes, flushes;
    int32_t status = -1;

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ASSERT_TRUE(SetResponse(g_tryLater, sizeof(g_tryLater), 200, ""));
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, req);
    ASSERT_TRUE(ctx != NULL);
    /* Complete HTTP through its public API so only OCSP allocation remains. */
    ASSERT_EQ(HITLS_HTTP_ReqCtxExchange(ctx, &body, &len), BSL_SUCCESS);
    ASSERT_COMPARE("cached body", body, len, g_tryLater, sizeof(g_tryLater));
    reads = g_wire.reads;
    writes = g_wire.writes;
    flushes = g_wire.flushes;
    g_faultHits = 0;
    STUB_REPLACE(BSL_SAL_Calloc, FailNextCalloc);
    ASSERT_EQ(HITLS_OCSP_HttpReqCtxExchange(ctx, &resp), BSL_MALLOC_FAIL);
    STUB_RESTORE(BSL_SAL_Calloc);
    ASSERT_EQ(g_faultHits, 1);
    ASSERT_TRUE(resp == NULL);
    ASSERT_EQ(g_wire.reads, reads);
    ASSERT_EQ(g_wire.writes, writes);
    ASSERT_EQ(g_wire.flushes, flushes);
    BSL_ERR_ClearError();

    ASSERT_EQ(HITLS_OCSP_HttpReqCtxExchange(ctx, &resp), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(resp != NULL);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_STATUS, &status, sizeof(status)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(status, HITLS_OCSP_RESP_STATUS_TRY_LATER);
    ASSERT_EQ(g_wire.reads, reads);
    ASSERT_EQ(g_wire.writes, writes);
    ASSERT_EQ(g_wire.flushes, flushes);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    STUB_RESTORE(BSL_SAL_Calloc);
    HITLS_OCSP_RespFree(resp);
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_OCSP_HTTP_TC005
 * @brief Propagate a transport write failure through the adapter.
 * @expect The injected UIO exception and NULL response.
 */
/* BEGIN_CASE */
void SDV_OCSP_HTTP_TC005(void)
{
    HITLS_HTTP_ReqCtx *ctx = NULL;
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_Req *req = NULL;
    BSL_UIO *uio = NULL;

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, req);
    ASSERT_TRUE(ctx != NULL);
    g_wire.writeError = BSL_UIO_IO_EXCEPTION;
    ASSERT_EQ(HITLS_OCSP_HttpReqCtxExchange(ctx, &resp), BSL_UIO_IO_EXCEPTION);
    ASSERT_TRUE(resp == NULL);
EXIT:
    HITLS_OCSP_RespFree(resp);
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_OCSP_HTTP_TC008
 * @brief Use generic HTTP controls on an OCSP context.
 * @expect Limit round trips succeed and an unknown command is rejected.
 */
/* BEGIN_CASE */
void SDV_OCSP_HTTP_TC008(void)
{
    HITLS_HTTP_ReqCtx *ctx = NULL;
    HITLS_OCSP_Req *req = NULL;
    BSL_UIO *uio = NULL;
    uint32_t length = 50 * 1024; /* 50 KiB response limit. */
    uint32_t lines = 64; /* Response header count limit. */
    uint32_t actual = 0;

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, req);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_RESP_LEN, &length, sizeof(length)), BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_MAX_RESP_LEN, &actual, sizeof(actual)), BSL_SUCCESS);
    ASSERT_EQ(actual, length);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_SET_MAX_RESP_HDR_LINES, &lines, sizeof(lines)), BSL_SUCCESS);
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, HITLS_HTTP_CTRL_GET_MAX_RESP_HDR_LINES, &actual, sizeof(actual)), BSL_SUCCESS);
    ASSERT_EQ(actual, lines);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_EQ(HITLS_HTTP_ReqCtxCtrl(ctx, 9999, &actual, sizeof(actual)), BSL_HTTP_ERR_PARAM); /* Unknown command. */
EXIT:
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_OCSP_HTTP_TC010
 * @brief Reject NULL, injected and oversized Host values.
 * @expect HTTP parameter errors.
 */
/* BEGIN_CASE */
void SDV_OCSP_HTTP_TC010(void)
{
    HITLS_HTTP_ReqCtx *ctx = NULL;
    HITLS_OCSP_Req *req = NULL;
    BSL_UIO *uio = NULL;
    char tooLong[5000]; /* Above the 4096-byte header-value limit. */

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, OCSP_HTTP_PATH, req);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, "Host", NULL), BSL_HTTP_ERR_PARAM);
    ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, "Host", "bad\r\nX-Inject: 1"), BSL_HTTP_ERR_PARAM);
    memset(tooLong, 'a', sizeof(tooLong) - 1);
    tooLong[sizeof(tooLong) - 1] = 0;
    ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, "Host", tooLong), BSL_HTTP_ERR_PARAM);
EXIT:
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_OCSP_HTTP_TC011
 * @brief Carry the certificate AIA host and path into an OCSP HTTP exchange.
 * @expect Fixed test resolver address, matching wire headers and internalError response.
 */
/* BEGIN_CASE */
void SDV_OCSP_HTTP_TC011(void)
{
    HITLS_HTTP_ReqCtx *ctx = NULL;
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_X509_Cert *cert = NULL;
    BslList *urls = NULL;
    HITLS_OCSP_Req *req = NULL;
    BSL_UIO *uio = NULL;
    BSL_Buffer certBuf = {(uint8_t *)g_certWithOcspUrlDer, sizeof(g_certWithOcspUrlDer)};
    BSL_Buffer *urlBuf = NULL;
    uint8_t internalError[] = {0x30, 0x03, 0x0a, 0x01, 0x02}; /* OCSP status 2: internalError. */
    char host[128] = {0}, path[256] = {0}, url[256];
    uint16_t port = 0;
    uint8_t ip[16] = {0};
    uint8_t expectedIp[] = {10, 1, 2, 3}; /* Hermetic resolver address; no connection is made. */
    uint32_t ipLen = 0;
    int32_t status = -1;

    TestMemInit();
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(PrepareExchange(&req, &uio));
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &certBuf, &cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_OCSP_GetCertOcspUrls(cert, &urls), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(urls != NULL);
    ASSERT_EQ(BSL_LIST_COUNT(urls), 1);
    urlBuf = BSL_LIST_GetIndexNode(0, urls);
    ASSERT_TRUE(urlBuf != NULL && urlBuf->dataLen < sizeof(url));
    memcpy(url, urlBuf->data, urlBuf->dataLen);
    url[urlBuf->dataLen] = 0;

    ASSERT_EQ(OcspHttpParseUrl(url, host, sizeof(host), &port, path, sizeof(path)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(strcmp(host, "status.geotrust.com") == 0);
    ASSERT_EQ(port, 80); /* Default HTTP port. */
    ASSERT_TRUE(strcmp(path, "/") == 0);
    ASSERT_EQ(OcspHttpHostToIp(host, ip, &ipLen), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("resolver address", ip, ipLen, expectedIp, sizeof(expectedIp));
    ASSERT_TRUE(SetResponse(internalError, sizeof(internalError), 200, ""));
    ctx = HITLS_OCSP_HttpReqCtxNew(uio, path, req);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(HITLS_HTTP_ReqCtxAddHeader(ctx, "Host", host), BSL_SUCCESS);
    ASSERT_EQ(Exchange(ctx, &resp), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(resp != NULL);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_STATUS, &status, sizeof(status)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(status, HITLS_OCSP_RESP_STATUS_INTERNAL_ERROR);
    ASSERT_TRUE(strstr((char *)g_wire.sent, "POST / HTTP/1.0\r\n") != NULL);
    ASSERT_TRUE(strstr((char *)g_wire.sent, "Host: status.geotrust.com\r\n") != NULL);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_OCSP_RespFree(resp);
    HITLS_OCSP_HttpReqCtxFree(ctx);
    HITLS_OCSP_ReqFree(req);
    BSL_LIST_FREE(urls, BslBufferFree);
    HITLS_X509_CertFree(cert);
    BSL_UIO_Free(uio);
    BSL_ERR_ClearError();
}
/* END_CASE */
