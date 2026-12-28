/*
 * This file is part of the openHiTLS project.
 *
 * openHiTLS is licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *     http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

/* INCLUDE_BASE test_suite_sdv_ocsp */

/* BEGIN_HEADER */
#include <limits.h>
#include <stdlib.h>
#include "hitls_pki_ocsp.h"
#include "hitls_pki_errno.h"
#include "bsl_err.h"
#include "bsl_uio.h"
#include "sal_file.h"
#include "crypt_eal_codecs.h"
#include "crypt_eal_md.h"
#include "crypt_eal_rand.h"
#include "crypto_test_util.h"

#define MISC_ROOT "../testdata/cert/asn1/cms/signeddata/chain/root_ca.crt"
#define MISC_ISSUER "../testdata/cert/ocsp/c14-h1-interca-by-h0.cert.pem"
/* Fixed OCSP observation instant: 2026-10-26 12:00:00 UTC. */
static const BSL_TIME g_miscTime = {.year = 2026, .month = 10, .day = 26, .hour = 12};
static const int64_t g_miscUtc = 1793016000;
STUB_DEFINE_RET1(int32_t, BSL_SAL_SysTimeGet, BSL_TIME *);
STUB_DEFINE_RET2(int32_t, BSL_SAL_DateToUtcTimeConvert, const BSL_TIME *, int64_t *);
STUB_DEFINE_RET2(void *, BSL_SAL_Dump, const void *, uint32_t);
STUB_DEFINE_RET1(void *, BSL_SAL_Malloc, uint32_t);

/* Deterministic arithmetic blinding input for repeatable allocation paths. */
static int32_t MiscRandomEx(void *ctx, uint8_t *out, uint32_t len)
{
    (void)ctx;
    memset(out, 1, len);
    return 0;
}

static int32_t MiscTime(BSL_TIME *out)
{
    *out = g_miscTime;
    return BSL_SUCCESS;
}

static int32_t FailDate(const BSL_TIME *time, int64_t *out)
{
    (void)time;
    (void)out;
    g_injected = true;
    return BSL_INTERNAL_EXCEPTION;
}

static void FreeUrl(void *value)
{
    BSL_Buffer *url = value;
    BSL_SAL_Free(url->data);
    BSL_SAL_Free(url);
}

static uint32_t g_urlCopies;
static void *FailSecondUrl(const void *src, uint32_t size)
{
    void *out;

    if (size == strlen("http://b.test/ocsp") && memcmp(src, "http://b.test/ocsp", size) == 0) {
        g_urlCopies++;
        g_injected = true;
        return NULL;
    }
    STUB_RESTORE(BSL_SAL_Dump);
    out = BSL_SAL_Dump(src, size);
    STUB_REPLACE(BSL_SAL_Dump, FailSecondUrl);
    return out;
}

/* Compare the entire captured output, including indentation and the final newline. */
#ifdef HITLS_PKI_INFO_OCSP
static int ComparePrint(BSL_UIO *uio, const char *expectedPath)
{
    BSL_Buffer expected = {0};
    uint8_t *actual = NULL;
    uint32_t actualLen = 0;
    int result = 1;

    ASSERT_EQ(BSL_SAL_ReadFile(expectedPath, &expected.data, &expected.dataLen), 0);
    ASSERT_TRUE(expected.dataLen > 0 && expected.dataLen < UINT32_MAX);
    /* One extra byte makes appended output fail the length comparison. */
    actual = BSL_SAL_Malloc(expected.dataLen + 1);
    ASSERT_TRUE(actual != NULL);
    ASSERT_EQ(BSL_UIO_Read(uio, actual, expected.dataLen + 1, &actualLen), 0);
    ASSERT_COMPARE("complete printed output", actual, actualLen, expected.data, expected.dataLen);
    result = 0;

EXIT:
    BSL_SAL_Free(expected.data);
    BSL_SAL_Free(actual);
    return result;
}
#endif

/* Fault scopes exclude fixture setup, assertions and cleanup. */
typedef enum {
    ALLOC_ID, ALLOC_SINGLE_REQ, ALLOC_REQ, ALLOC_SINGLE_RESP, ALLOC_BASIC, ALLOC_RESP,
    ALLOC_ADD_REQ_EMPTY, ALLOC_ADD_REQ_ONE, ALLOC_ADD_RESP_EMPTY, ALLOC_ADD_RESP_ONE,
    ALLOC_REQ_NONCE_EMPTY, ALLOC_REQ_NONCE_OLD, ALLOC_RESP_NONCE_EMPTY, ALLOC_RESP_NONCE_OLD,
    ALLOC_RANDOM_EMPTY, ALLOC_RANDOM_OLD,
    ALLOC_AIA, ALLOC_TLSFEATURE, ALLOC_EKU,
    ALLOC_PARSE_REQ, ALLOC_PARSE_RESP, ALLOC_ENCODE_REQ, ALLOC_ENCODE_RESP,
    ALLOC_SIGN_REQ, ALLOC_SIGN_RESP, ALLOC_VERIFY_REQ_EXTERNAL, ALLOC_VERIFY_REQ_INTERNAL,
    ALLOC_VERIFY_RESP_EXTERNAL, ALLOC_VERIFY_RESP_INTERNAL
} MiscAllocOp;

typedef struct {
    HITLS_X509_Cert *cert, *root;
    CRYPT_EAL_MdCtx *md;
    CRYPT_EAL_PkeyCtx *key;
    HITLS_OCSP_CertId *id, *newId;
    HITLS_OCSP_SingleReq *singleReq, *newSingleReq;
    HITLS_OCSP_SingleResp *singleResp, *newSingleResp;
    HITLS_OCSP_Req *req, *newReq;
    HITLS_OCSP_BasicResp *basic, *newBasic;
    HITLS_OCSP_Resp *resp, *newResp;
    HITLS_X509_StoreCtx *store;
    BslList *certs;
    BSL_Buffer encoded;
    HITLS_X509_ExtAia aia;
    HITLS_X509_ExtTlsFeature feature;
    HITLS_X509_ExtExKeyUsage eku;
    bool borrowedBasic;
} MiscAllocFixture;

static uint8_t g_oldNonce[32]; /* 32 bytes: existing Nonce before replacement. */
static uint8_t g_newNonce[32]; /* 32 bytes: replacement or deterministic random Nonce. */
STUB_DEFINE_RET2(int32_t, CRYPT_EAL_Randbytes, uint8_t *, uint32_t);

static int32_t MiscRandom(uint8_t *out, uint32_t len)
{
    memset(out, 0xff, len); /* 0xff: deterministic replacement bytes. */
    return 0;
}

static void AllocCleanup(MiscAllocFixture *f)
{
    HITLS_OCSP_CertIdFree(f->id);
    HITLS_OCSP_CertIdFree(f->newId);
    HITLS_OCSP_SingleReqFree(f->singleReq);
    HITLS_OCSP_SingleReqFree(f->newSingleReq);
    HITLS_OCSP_SingleRespFree(f->singleResp);
    HITLS_OCSP_SingleRespFree(f->newSingleResp);
    HITLS_OCSP_ReqFree(f->req);
    HITLS_OCSP_ReqFree(f->newReq);
    if (!f->borrowedBasic) {
        HITLS_OCSP_BasicRespFree(f->basic);
    }
    HITLS_OCSP_BasicRespFree(f->newBasic);
    HITLS_OCSP_RespFree(f->resp);
    HITLS_OCSP_RespFree(f->newResp);
    BSL_SAL_Free(f->encoded.data);
    HITLS_X509_ClearAia(&f->aia);
    HITLS_X509_ClearTlsFeature(&f->feature);
    HITLS_X509_ClearExtendedKeyUsage(&f->eku);
    BSL_LIST_FREE(f->certs, KeepCert);
    HITLS_X509_StoreCtxFree(f->store);
    HITLS_X509_CertFree(f->cert);
    HITLS_X509_CertFree(f->root);
    CRYPT_EAL_MdFreeCtx(f->md);
    CRYPT_EAL_PkeyFreeCtx(f->key);
    memset(f, 0, sizeof(*f));
}

/* Build only unsigned signing inputs; certificates and keys are read from files. */
static int MiscUnsigned(MiscAllocFixture *f, bool request)
{
    HITLS_OCSP_CertId *id = NULL;
    HITLS_OCSP_SingleReq *reqItem = NULL;
    HITLS_OCSP_SingleResp *respItem = NULL;
    BSL_TIME revoked = g_miscTime;
    uint32_t i;
    int result = 1;

    f->md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(f->md != NULL);
    if (request) {
        f->req = HITLS_OCSP_ReqNew();
        ASSERT_TRUE(f->req != NULL);
    } else {
        f->basic = HITLS_OCSP_BasicRespNew();
        ASSERT_TRUE(f->basic != NULL);
    }
    revoked.hour = 11; /* Revocation one hour before thisUpdate. */
    for (i = 0; i < 2; i++) { /* Two entries exercise list handling during signing. */
        id = HITLS_OCSP_CertIdNewFromCert(f->md, f->cert, f->root);
        ASSERT_TRUE(id != NULL);
        if (request) {
            reqItem = HITLS_OCSP_SingleReqNew(id);
            ASSERT_TRUE(reqItem != NULL);
            id = NULL;
            ASSERT_EQ(HITLS_OCSP_ReqCtrl(f->req, HITLS_OCSP_REQ_ADD_SINGLEREQ, reqItem, sizeof(reqItem)), 0);
            reqItem = NULL;
        } else {
            respItem = HITLS_OCSP_SingleRespNew(id,
                i == 0 ? HITLS_OCSP_CERT_STATUS_GOOD : HITLS_OCSP_CERT_STATUS_REVOKED, &g_miscTime);
            ASSERT_TRUE(respItem != NULL);
            id = NULL;
            if (i != 0) {
                ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(respItem, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME,
                    &revoked, sizeof(revoked)), 0);
            }
            ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(f->basic, HITLS_OCSP_BASICRESP_ADD_RESP,
                    respItem, sizeof(respItem)), 0);
            respItem = NULL;
        }
    }
    if (request) {
        ASSERT_EQ(HITLS_OCSP_ReqCtrl(f->req, HITLS_OCSP_REQ_SET_NONCE, g_oldNonce, sizeof(g_oldNonce)), 0);
    } else {
        ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(f->basic, HITLS_OCSP_BASICRESP_SET_NONCE,
            g_oldNonce, sizeof(g_oldNonce)), 0);
    }
    result = 0;
EXIT:
    HITLS_OCSP_CertIdFree(id);
    HITLS_OCSP_SingleReqFree(reqItem);
    HITLS_OCSP_SingleRespFree(respItem);
    return result;
}

static int AllocPrepare(MiscAllocFixture *f, MiscAllocOp op, Hex *reqDer, Hex *respDer, Hex *certDer,
    const char *signerFile, const char *keyFile)
{
    int result = 1;
    uint32_t rsaFlags = CRYPT_RSA_BLINDING;
    HITLS_OCSP_SingleReq *reqItem = NULL;
    HITLS_OCSP_SingleResp *respItem = NULL;
    HITLS_OCSP_CertId *id = NULL;

    if (op <= ALLOC_SINGLE_RESP || (op >= ALLOC_ADD_REQ_EMPTY && op <= ALLOC_ADD_RESP_ONE)) {
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, MISC_ROOT, &f->cert), 0);
        f->md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
        ASSERT_TRUE(f->md != NULL);
        if (op != ALLOC_ID && op != ALLOC_REQ) {
            f->id = HITLS_OCSP_CertIdNewFromCert(f->md, f->cert, f->cert);
            ASSERT_TRUE(f->id != NULL);
        }
    }
    if (op >= ALLOC_ADD_REQ_EMPTY && op <= ALLOC_RANDOM_OLD) {
        if (op == ALLOC_ADD_RESP_EMPTY || op == ALLOC_ADD_RESP_ONE ||
            op == ALLOC_RESP_NONCE_EMPTY || op == ALLOC_RESP_NONCE_OLD) {
            f->basic = HITLS_OCSP_BasicRespNew();
            ASSERT_TRUE(f->basic != NULL);
        } else {
            f->req = HITLS_OCSP_ReqNew();
            ASSERT_TRUE(f->req != NULL);
        }
        if (op == ALLOC_ADD_REQ_EMPTY || op == ALLOC_ADD_REQ_ONE) {
            f->singleReq = HITLS_OCSP_SingleReqNew(f->id);
            ASSERT_TRUE(f->singleReq != NULL);
            f->id = NULL;
        }
        if (op == ALLOC_ADD_RESP_EMPTY || op == ALLOC_ADD_RESP_ONE) {
            f->singleResp = HITLS_OCSP_SingleRespNew(f->id, HITLS_OCSP_CERT_STATUS_GOOD, &g_miscTime);
            ASSERT_TRUE(f->singleResp != NULL);
            f->id = NULL;
        }
        if (op == ALLOC_ADD_REQ_ONE || op == ALLOC_ADD_RESP_ONE) {
            id = HITLS_OCSP_CertIdNewFromCert(f->md, f->cert, f->cert);
            ASSERT_TRUE(id != NULL);
            if (op == ALLOC_ADD_REQ_ONE) {
                reqItem = HITLS_OCSP_SingleReqNew(id);
                ASSERT_TRUE(reqItem != NULL);
                id = NULL;
                ASSERT_EQ(HITLS_OCSP_ReqCtrl(f->req, HITLS_OCSP_REQ_ADD_SINGLEREQ, reqItem, sizeof(reqItem)), 0);
                reqItem = NULL;
            } else {
                respItem = HITLS_OCSP_SingleRespNew(id, HITLS_OCSP_CERT_STATUS_GOOD, &g_miscTime);
                ASSERT_TRUE(respItem != NULL);
                id = NULL;
                ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(f->basic, HITLS_OCSP_BASICRESP_ADD_RESP,
                    respItem, sizeof(respItem)), 0);
                respItem = NULL;
            }
        }
        if (op == ALLOC_REQ_NONCE_OLD || op == ALLOC_RANDOM_OLD) {
            ASSERT_EQ(HITLS_OCSP_ReqCtrl(f->req, HITLS_OCSP_REQ_SET_NONCE, g_oldNonce, sizeof(g_oldNonce)), 0);
        }
        if (op == ALLOC_RESP_NONCE_OLD) {
            ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(f->basic, HITLS_OCSP_BASICRESP_SET_NONCE,
                g_oldNonce, sizeof(g_oldNonce)), 0);
        }
    }
    if (op >= ALLOC_AIA && op <= ALLOC_EKU) {
        ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)certDer, &f->cert), 0);
    }
    if (op == ALLOC_ENCODE_REQ || op == ALLOC_VERIFY_REQ_EXTERNAL || op == ALLOC_VERIFY_REQ_INTERNAL) {
        ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)reqDer, &f->req), 0);
    }
    if (op == ALLOC_ENCODE_RESP || op == ALLOC_VERIFY_RESP_EXTERNAL || op == ALLOC_VERIFY_RESP_INTERNAL) {
        ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)respDer, &f->resp), 0);
        ASSERT_EQ(HITLS_OCSP_RespCtrl(f->resp, HITLS_OCSP_RESP_GET_BASIC, &f->basic, sizeof(f->basic)), 0);
        f->borrowedBasic = true;
    }
    if (op == ALLOC_RESP || op >= ALLOC_SIGN_REQ) {
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, signerFile, &f->cert), 0);
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, MISC_ROOT, &f->root), 0);
        f->store = HITLS_X509_StoreCtxNew();
        f->certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
        ASSERT_TRUE(f->store != NULL && f->certs != NULL);
        ASSERT_EQ(HITLS_X509_StoreCtxCtrl(f->store, HITLS_X509_STORECTX_SET_TIME,
            (void *)&g_miscUtc, sizeof(g_miscUtc)), 0);
        ASSERT_EQ(HITLS_X509_StoreCtxCtrl(f->store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, f->root, 0), 0);
        if (op != ALLOC_VERIFY_REQ_INTERNAL && op != ALLOC_VERIFY_RESP_INTERNAL) {
            ASSERT_EQ(BSL_LIST_AddElement(f->certs, f->cert, BSL_LIST_POS_END), 0);
        }
        if (op <= ALLOC_SIGN_RESP) {
            ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &f->key), 0);
            /* Blinding randomness must not change the allocation sweep length. */
            ASSERT_EQ(CRYPT_EAL_PkeyCtrl(f->key, CRYPT_CTRL_CLR_RSA_FLAG, &rsaFlags, sizeof(rsaFlags)), 0);
            ASSERT_EQ(MiscUnsigned(f, op == ALLOC_SIGN_REQ), 0);
            if (op == ALLOC_RESP) {
                ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, f->key, NULL, f->cert, NULL, f->basic, 0), 0);
            }
        }
    }
    result = 0;
EXIT:
    HITLS_OCSP_CertIdFree(id);
    HITLS_OCSP_SingleReqFree(reqItem);
    HITLS_OCSP_SingleRespFree(respItem);
    return result;
}

static int32_t AllocInvoke(MiscAllocFixture *f, MiscAllocOp op, Hex *reqDer, Hex *respDer)
{
    switch (op) {
        case ALLOC_ID:
            f->newId = HITLS_OCSP_CertIdNewFromCert(f->md, f->cert, f->cert);
            return f->newId == NULL ? BSL_ERR_GetLastError() : 0;
        case ALLOC_SINGLE_REQ:
            f->newSingleReq = HITLS_OCSP_SingleReqNew(f->id);
            if (f->newSingleReq == NULL) { return BSL_ERR_GetLastError(); }
            f->id = NULL;
            return 0;
        case ALLOC_REQ:
            f->newReq = HITLS_OCSP_ReqNew();
            return f->newReq == NULL ? BSL_ERR_GetLastError() : 0;
        case ALLOC_SINGLE_RESP:
            f->newSingleResp = HITLS_OCSP_SingleRespNew(f->id, HITLS_OCSP_CERT_STATUS_GOOD, &g_miscTime);
            if (f->newSingleResp == NULL) { return BSL_ERR_GetLastError(); }
            f->id = NULL;
            return 0;
        case ALLOC_BASIC:
            f->newBasic = HITLS_OCSP_BasicRespNew();
            return f->newBasic == NULL ? BSL_ERR_GetLastError() : 0;
        case ALLOC_RESP:
            f->newResp = HITLS_OCSP_RespNew(HITLS_OCSP_RESP_STATUS_SUCCESSFUL, f->basic);
            if (f->newResp == NULL) { return BSL_ERR_GetLastError(); }
            f->basic = NULL;
            return 0;
        case ALLOC_ADD_REQ_EMPTY:
        case ALLOC_ADD_REQ_ONE:
            return HITLS_OCSP_ReqCtrl(f->req, HITLS_OCSP_REQ_ADD_SINGLEREQ, f->singleReq, sizeof(f->singleReq));
        case ALLOC_ADD_RESP_EMPTY:
        case ALLOC_ADD_RESP_ONE:
            return HITLS_OCSP_BasicRespCtrl(f->basic, HITLS_OCSP_BASICRESP_ADD_RESP,
                f->singleResp, sizeof(f->singleResp));
        case ALLOC_REQ_NONCE_EMPTY:
        case ALLOC_REQ_NONCE_OLD:
            return HITLS_OCSP_ReqCtrl(f->req, HITLS_OCSP_REQ_SET_NONCE, g_newNonce, sizeof(g_newNonce));
        case ALLOC_RESP_NONCE_EMPTY:
        case ALLOC_RESP_NONCE_OLD:
            return HITLS_OCSP_BasicRespCtrl(f->basic, HITLS_OCSP_BASICRESP_SET_NONCE, g_newNonce, sizeof(g_newNonce));
        case ALLOC_RANDOM_EMPTY:
        case ALLOC_RANDOM_OLD:
            return HITLS_OCSP_ReqCtrl(f->req, HITLS_OCSP_REQ_SET_NONCE, NULL, 0);
        case ALLOC_AIA:
            return HITLS_X509_CertCtrl(f->cert, HITLS_X509_EXT_GET_AIA, &f->aia, sizeof(f->aia));
        case ALLOC_TLSFEATURE:
            return HITLS_X509_CertCtrl(f->cert, HITLS_X509_EXT_GET_TLSFEATURE, &f->feature, sizeof(f->feature));
        case ALLOC_EKU:
            return HITLS_X509_CertCtrl(f->cert, HITLS_X509_EXT_GET_EXKUSAGE, &f->eku, sizeof(f->eku));
        case ALLOC_PARSE_REQ:
            return HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)reqDer, &f->newReq);
        case ALLOC_PARSE_RESP:
            return HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)respDer, &f->newResp);
        case ALLOC_ENCODE_REQ:
            return HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, f->req, &f->encoded);
        case ALLOC_ENCODE_RESP:
            return HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, f->resp, &f->encoded);
        case ALLOC_SIGN_REQ:
            return HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, f->key, NULL, f->cert, NULL, f->req, 0);
        case ALLOC_SIGN_RESP:
            return HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, f->key, NULL, f->cert, NULL, f->basic, 0);
        case ALLOC_VERIFY_REQ_EXTERNAL:
        case ALLOC_VERIFY_REQ_INTERNAL:
            return HITLS_OCSP_ReqVerify(f->req, f->certs, f->store, 0);
        case ALLOC_VERIFY_RESP_EXTERNAL:
        case ALLOC_VERIFY_RESP_INTERNAL:
            return HITLS_OCSP_BasicRespVerify(f->basic, f->certs, f->store, 0);
    }
    return HITLS_OCSP_ERR_INVALID_PARAM;
}

static int AllocObserve(MiscAllocFixture *f, MiscAllocOp op, int32_t ret, Hex *reqDer, Hex *respDer)
{
    uint32_t count = 0;
    HITLS_OCSP_CertId *referenceId = NULL;
    BslListNode *node = NULL;
    HITLS_X509_AccessDescription *access = NULL;
    BSL_Buffer *oid = NULL;
    uint32_t index = 0;
    const char *urls[] = {"http://a.test/ocsp", "http://b.test/ocsp"};
    int32_t features[] = {5, 17}; /* status_request and status_request_v2. */
    uint8_t usages[][8] = { /* OCSPSigning and serverAuth OID value bytes. */
        {0x2b, 6, 1, 5, 5, 7, 3, 9}, {0x2b, 6, 1, 5, 5, 7, 3, 1}
    };
    uint32_t initial = op == ALLOC_ADD_REQ_ONE || op == ALLOC_ADD_RESP_ONE;
    BSL_Buffer nonce = {0}, encoded = {0};
    bool signedFlag = false;
    int result = 1;
    int32_t expected;

    if (op == ALLOC_ID && ret == 0) {
        /* A successful return must preserve the complete CertID after an allocation failure. */
        referenceId = HITLS_OCSP_CertIdNewFromCert(f->md, f->cert, f->cert);
        ASSERT_TRUE(referenceId != NULL);
        ASSERT_EQ(HITLS_OCSP_CertIdCmp(f->newId, referenceId), 0);
    } else if (op == ALLOC_ADD_REQ_EMPTY || op == ALLOC_ADD_REQ_ONE) {
        if (ret == 0) { f->singleReq = NULL; }
        ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(f->req, &count), 0);
        ASSERT_EQ(count, initial + (ret == 0));
    } else if (op == ALLOC_ADD_RESP_EMPTY || op == ALLOC_ADD_RESP_ONE) {
        if (ret == 0) { f->singleResp = NULL; }
        ASSERT_EQ(HITLS_OCSP_BasicRespGetRespCount(f->basic, &count), 0);
        ASSERT_EQ(count, initial + (ret == 0));
    } else if (op >= ALLOC_REQ_NONCE_EMPTY && op <= ALLOC_RANDOM_OLD) {
        expected = ret != 0 && (op == ALLOC_REQ_NONCE_EMPTY || op == ALLOC_RESP_NONCE_EMPTY ||
            op == ALLOC_RANDOM_EMPTY) ? HITLS_X509_ERR_EXT_NOT_FOUND : 0;
        if (op == ALLOC_RESP_NONCE_EMPTY || op == ALLOC_RESP_NONCE_OLD) {
            ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(f->basic, HITLS_OCSP_BASICRESP_GET_NONCE,
                &nonce, sizeof(nonce)), expected);
        } else {
            ASSERT_EQ(HITLS_OCSP_ReqCtrl(f->req, HITLS_OCSP_REQ_GET_NONCE, &nonce, sizeof(nonce)), expected);
        }
        if (expected == 0) {
            ASSERT_COMPARE("Nonce", nonce.data, nonce.dataLen,
                ret == 0 ? g_newNonce : g_oldNonce, sizeof(g_newNonce));
        }
    } else if (op == ALLOC_AIA) {
        if (ret != 0) { ASSERT_TRUE(f->aia.descriptions == NULL); }
        else {
            ASSERT_EQ(BSL_LIST_COUNT(f->aia.descriptions), 2); /* Two ordered OCSP URIs. */
            for (node = BSL_LIST_FirstNode(f->aia.descriptions); node != NULL;
                node = BSL_LIST_GetNextNode(f->aia.descriptions, node)) {
                access = BSL_LIST_GetData(node);
                ASSERT_EQ(access->location.type, HITLS_X509_GN_URI);
                ASSERT_COMPARE("URI", access->location.value.data, access->location.value.dataLen,
                    urls[index], strlen(urls[index]));
                index++;
            }
        }
        HITLS_X509_ClearAia(&f->aia);
    } else if (op == ALLOC_TLSFEATURE) {
        if (ret != 0) { ASSERT_TRUE(f->feature.features == NULL); }
        else {
            ASSERT_EQ(BSL_LIST_COUNT(f->feature.features), 2); /* Features 5 and 17. */
            for (node = BSL_LIST_FirstNode(f->feature.features); node != NULL;
                node = BSL_LIST_GetNextNode(f->feature.features, node)) {
                ASSERT_EQ(*(int32_t *)BSL_LIST_GetData(node), features[index++]);
            }
        }
        HITLS_X509_ClearTlsFeature(&f->feature);
    } else if (op == ALLOC_EKU) {
        if (ret != 0) { ASSERT_TRUE(f->eku.oidList == NULL); }
        else {
            ASSERT_EQ(BSL_LIST_COUNT(f->eku.oidList), 2); /* OCSPSigning and serverAuth. */
            for (node = BSL_LIST_FirstNode(f->eku.oidList); node != NULL;
                node = BSL_LIST_GetNextNode(f->eku.oidList, node)) {
                oid = BSL_LIST_GetData(node);
                ASSERT_COMPARE("EKU", oid->data, oid->dataLen, usages[index++], sizeof(usages[0]));
            }
        }
        HITLS_X509_ClearExtendedKeyUsage(&f->eku);
    } else if (op == ALLOC_PARSE_REQ) {
        if (ret != 0) { ASSERT_TRUE(f->newReq == NULL); }
        else {
            ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, f->newReq, &encoded), 0);
            ASSERT_COMPARE("parsed request", encoded.data, encoded.dataLen, reqDer->x, reqDer->len);
        }
    } else if (op == ALLOC_PARSE_RESP) {
        if (ret != 0) { ASSERT_TRUE(f->newResp == NULL); }
        else {
            ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, f->newResp, &encoded), 0);
            ASSERT_COMPARE("parsed response", encoded.data, encoded.dataLen, respDer->x, respDer->len);
        }
    } else if (op == ALLOC_ENCODE_REQ || op == ALLOC_ENCODE_RESP) {
        if (ret != 0) { ASSERT_TRUE(f->encoded.data == NULL); }
        else {
            ASSERT_COMPARE("encoded DER", f->encoded.data, f->encoded.dataLen,
                op == ALLOC_ENCODE_REQ ? reqDer->x : respDer->x, op == ALLOC_ENCODE_REQ ? reqDer->len : respDer->len);
        }
        BSL_SAL_Free(f->encoded.data);
        f->encoded = (BSL_Buffer){0};
    } else if (op == ALLOC_SIGN_REQ) {
        ASSERT_EQ(HITLS_OCSP_ReqIsSigned(f->req, &signedFlag), 0);
        ASSERT_EQ(signedFlag, ret == 0);
        if (ret == 0) {
            ASSERT_EQ(HITLS_OCSP_ReqVerify(f->req, f->certs, NULL, HITLS_OCSP_VFY_TRUSTOTHER), 0);
        }
    } else if (op == ALLOC_SIGN_RESP) {
        /* TRUSTOTHER isolates signature validity from the synthetic target issuer. */
        ASSERT_EQ(HITLS_OCSP_BasicRespVerify(f->basic, f->certs, NULL, HITLS_OCSP_VFY_TRUSTOTHER),
            ret == 0 ? 0 : HITLS_OCSP_ERR_NOT_SIGNED);
    }
    result = 0;
EXIT:
    HITLS_OCSP_CertIdFree(referenceId);
    BSL_SAL_Free(encoded.data);
    return result;
}

static uint32_t g_faultNumber;
/* expected contains one big-endian int32 return code per injected allocation. */
static int AllocSweep(MiscAllocOp op, Hex *reqDer, Hex *respDer, Hex *certDer,
    const char *signerFile, const char *keyFile, Hex *expected, uint32_t *offset)
{
    MiscAllocFixture fixture = {0};
    uint32_t count = 0, hit, i;
    int32_t ret, expectedRet;
    int result = 1;

    ASSERT_EQ(AllocPrepare(&fixture, op, reqDer, respDer, certDer, signerFile, keyFile), 0);
    STUB_EnableMallocFail(false);
    STUB_ResetMallocCount();
    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
    ret = AllocInvoke(&fixture, op, reqDer, respDer);
    count = STUB_GetMallocCallCount();
    STUB_RESTORE(BSL_SAL_Malloc);
    ASSERT_EQ(ret, 0);
    ASSERT_EQ(AllocObserve(&fixture, op, ret, reqDer, respDer), 0);
    AllocCleanup(&fixture);

    for (i = 0; i < count; i++) {
        ASSERT_EQ(AllocPrepare(&fixture, op, reqDer, respDer, certDer, signerFile, keyFile), 0);
        BSL_ERR_ClearError();
        STUB_ResetMallocCount();
        STUB_SetMallocFailIndex(i);
        STUB_EnableMallocFail(true);
        STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
        ret = AllocInvoke(&fixture, op, reqDer, respDer);
        hit = STUB_GetMallocCallCount();
        STUB_RESTORE(BSL_SAL_Malloc);
        ASSERT_TRUE(hit > i);
        g_faultNumber++;
        ASSERT_TRUE(*offset + sizeof(uint32_t) <= expected->len);
        expectedRet = ((uint32_t)expected->x[*offset] << 24) | ((uint32_t)expected->x[*offset + 1] << 16) |
            ((uint32_t)expected->x[*offset + 2] << 8) | expected->x[*offset + 3]; /* Big-endian 32-bit code. */
        ASSERT_EQ(ret, expectedRet);
        *offset += sizeof(uint32_t);
        ASSERT_EQ(AllocObserve(&fixture, op, ret, reqDer, respDer), 0);
        if (ret != 0) {
            BSL_ERR_ClearError();
            ASSERT_EQ(AllocInvoke(&fixture, op, reqDer, respDer), 0);
            ASSERT_EQ(AllocObserve(&fixture, op, 0, reqDer, respDer), 0);
        }
        AllocCleanup(&fixture);
    }
    result = 0;
EXIT:
    STUB_RESTORE(BSL_SAL_Malloc);
    AllocCleanup(&fixture);
    return result;
}

/* END_HEADER */

/**
 * @test SDV_PKI_OCSP_CHECK_NONCE_TC001
 * @brief Compare matching, mismatching, absent and NULL Nonces.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CHECK_NONCE_TC001(void)
{
    HITLS_OCSP_Req *req = NULL, *emptyReq = NULL;
    HITLS_OCSP_BasicResp *resp = NULL, *emptyResp = NULL;
    uint8_t nonce[] = {1, 2, 3}; /* Two-byte Nonce and one extra byte for a length mismatch. */
    HITLS_OCSP_NonceStatus status = -1;

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    emptyReq = HITLS_OCSP_ReqNew();
    resp = HITLS_OCSP_BasicRespNew();
    emptyResp = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(req != NULL && emptyReq != NULL && resp != NULL && emptyResp != NULL);

    /* Both Nonces contain 01 02: equal length and content. */
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, nonce, 2), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(resp, HITLS_OCSP_BASICRESP_SET_NONCE, nonce, 2), 0);
    ASSERT_EQ(HITLS_OCSP_CheckNonce(req, resp, &status), 0);
    ASSERT_EQ(status, HITLS_OCSP_NONCE_EQUAL);

    /* Request contains 01 02; response contains 01 02 03: different lengths. */
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(resp, HITLS_OCSP_BASICRESP_SET_NONCE, nonce, sizeof(nonce)), 0);
    ASSERT_EQ(HITLS_OCSP_CheckNonce(req, resp, &status), 0);
    ASSERT_EQ(status, HITLS_OCSP_NONCE_NOT_EQUAL);

    /* Request retains 01 02; response becomes 01 03: equal length, different content. */
    nonce[1] = 3; /* 03: replacement final byte. */
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(resp, HITLS_OCSP_BASICRESP_SET_NONCE, nonce, 2), 0); /* 2-byte Nonce. */
    ASSERT_EQ(HITLS_OCSP_CheckNonce(req, resp, &status), 0);
    ASSERT_EQ(status, HITLS_OCSP_NONCE_NOT_EQUAL);

    /* Both objects exist, but neither contains a Nonce. */
    ASSERT_EQ(HITLS_OCSP_CheckNonce(emptyReq, emptyResp, &status), 0);
    ASSERT_EQ(status, HITLS_OCSP_NONCE_BOTH_ABSENT);

    /* Only the response contains a Nonce; the request has no Nonce extension. */
    ASSERT_EQ(HITLS_OCSP_CheckNonce(emptyReq, resp, &status), 0);
    ASSERT_EQ(status, HITLS_OCSP_NONCE_RESP_ONLY);

    /* Only the request contains a Nonce; the response has no Nonce extension. */
    ASSERT_EQ(HITLS_OCSP_CheckNonce(req, emptyResp, &status), 0);
    ASSERT_EQ(status, HITLS_OCSP_NONCE_REQ_ONLY);

    /* Both NULL objects are treated as having no Nonce. */
    ASSERT_EQ(HITLS_OCSP_CheckNonce(NULL, NULL, &status), 0);
    ASSERT_EQ(status, HITLS_OCSP_NONCE_BOTH_ABSENT);

    /* The NULL request has no Nonce; only the response contains one. */
    ASSERT_EQ(HITLS_OCSP_CheckNonce(NULL, resp, &status), 0);
    ASSERT_EQ(status, HITLS_OCSP_NONCE_RESP_ONLY);

    /* The NULL response has no Nonce; only the request contains one. */
    ASSERT_EQ(HITLS_OCSP_CheckNonce(req, NULL, &status), 0);
    ASSERT_EQ(status, HITLS_OCSP_NONCE_REQ_ONLY);

EXIT:
    HITLS_OCSP_ReqFree(req);
    HITLS_OCSP_ReqFree(emptyReq);
    HITLS_OCSP_BasicRespFree(resp);
    HITLS_OCSP_BasicRespFree(emptyResp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CHECK_NONCE_TC002
 * @brief Reject a NULL Nonce status output.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CHECK_NONCE_TC002(void)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_OCSP_BasicResp *resp = NULL;

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    resp = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(req != NULL && resp != NULL);

    ASSERT_EQ(HITLS_OCSP_CheckNonce(req, resp, NULL), HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    HITLS_OCSP_ReqFree(req);
    HITLS_OCSP_BasicRespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CHECK_VALIDITY_TC001
 * @brief Check time boundaries and error precedence from independent DER.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CHECK_VALIDITY_TC001(Hex *der, char *driftSec, char *maxageSec, int expectedRet)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_SingleResp *single = NULL;

    /* SDV integer arguments are 32-bit; decimal strings preserve the int64_t limits. */
    int64_t drift = strtoll(driftSec, NULL, 10);
    int64_t age = strtoll(maxageSec, NULL, 10);

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(basic, 0, &single), 0);

    STUB_REPLACE(BSL_SAL_SysTimeGet, MiscTime);
    ASSERT_EQ(HITLS_OCSP_CheckValidity(single, drift, age), expectedRet);

EXIT:
    STUB_RESTORE(BSL_SAL_SysTimeGet);
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CHECK_VALIDITY_TC002
 * @brief Propagate date conversion failure.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CHECK_VALIDITY_TC002(Hex *der)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_SingleResp *single = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(basic, 0, &single), 0);

    STUB_REPLACE(BSL_SAL_SysTimeGet, MiscTime);
    g_injected = false;
    STUB_REPLACE(BSL_SAL_DateToUtcTimeConvert, FailDate);
    ASSERT_EQ(HITLS_OCSP_CheckValidity(single, 0, 3600), BSL_INTERNAL_EXCEPTION); /* 3600: one-hour age. */
    ASSERT_TRUE(g_injected);

EXIT:
    STUB_RESTORE(BSL_SAL_SysTimeGet);
    STUB_RESTORE(BSL_SAL_DateToUtcTimeConvert);
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CHECK_VALIDITY_TC003
 * @brief Accept convertible year boundaries with INT64_MAX tolerances.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CHECK_VALIDITY_TC003(void)
{
    HITLS_X509_Cert *cert = NULL;
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_OCSP_CertId *id = NULL;
    HITLS_OCSP_SingleResp *single = NULL;
    int64_t utc = 0;
    uint32_t i;
    /* 1970 and UINT16_MAX: lower and upper convertible BSL_TIME years. */
    BSL_TIME extremes[] = {{.year = 1970, .month = 1, .day = 1},
        {.year = UINT16_MAX, .month = 12, .day = 31}};

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, MISC_ROOT, &cert), 0);
    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(md != NULL);
    STUB_REPLACE(BSL_SAL_SysTimeGet, MiscTime);

    for (i = 0; i < sizeof(extremes) / sizeof(extremes[0]); i++) {
        ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&extremes[i], &utc), 0);
        id = HITLS_OCSP_CertIdNewFromCert(md, cert, cert);
        ASSERT_TRUE(id != NULL);
        single = HITLS_OCSP_SingleRespNew(id, HITLS_OCSP_CERT_STATUS_GOOD, &extremes[i]);
        ASSERT_TRUE(single != NULL);
        id = NULL;
        ASSERT_EQ(HITLS_OCSP_CheckValidity(single, INT64_MAX, INT64_MAX), 0);
        HITLS_OCSP_SingleRespFree(single);
        single = NULL;
    }

EXIT:
    STUB_RESTORE(BSL_SAL_SysTimeGet);
    HITLS_OCSP_SingleRespFree(single);
    HITLS_OCSP_CertIdFree(id);
    CRYPT_EAL_MdFreeCtx(md);
    HITLS_X509_CertFree(cert);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_GET_OCSP_URL_TC001
 * @brief Filter AIA entries and preserve ordered URI copies after certificate release.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_GET_OCSP_URL_TC001(Hex *der)
{
    HITLS_X509_Cert *cert = NULL;
    BslList *urls = NULL;
    BslListNode *node = NULL;
    BSL_Buffer *url = NULL;
    const char *expected[] = {"http://a.test/ocsp", "http://b.test/ocsp"};
    uint32_t i = 0;

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_GetCertOcspUrls(cert, &urls), 0);
    HITLS_X509_CertFree(cert);
    cert = NULL;

    ASSERT_EQ(BSL_LIST_COUNT(urls), 2); /* Only the two OCSP URI entries survive filtering. */
    for (node = BSL_LIST_FirstNode(urls); node != NULL; node = BSL_LIST_GetNextNode(urls, node)) {
        url = BSL_LIST_GetData(node);
        ASSERT_COMPARE("URI", url->data, url->dataLen, expected[i], strlen(expected[i]));
        i++;
    }

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_LIST_FREE(urls, FreeUrl);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_GET_OCSP_URL_TC002
 * @brief Report no URL for missing AIA or non-OCSP/non-URI entries.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_GET_OCSP_URL_TC002(Hex *der)
{
    HITLS_X509_Cert *cert = NULL;
    BslList *urls = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_GetCertOcspUrls(cert, &urls), HITLS_OCSP_ERR_NO_OCSP_URL);
    ASSERT_TRUE(urls == NULL);

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_LIST_FREE(urls, FreeUrl);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_GET_OCSP_URL_TC003
 * @brief Release the first URL when copying the second URL fails.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_GET_OCSP_URL_TC003(Hex *der)
{
    HITLS_X509_Cert *cert = NULL;
    BslList *urls = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &cert), 0);
    g_injected = false;
    g_urlCopies = 0;
    STUB_REPLACE(BSL_SAL_Dump, FailSecondUrl);
    ASSERT_EQ(HITLS_OCSP_GetCertOcspUrls(cert, &urls), BSL_MALLOC_FAIL);
    STUB_RESTORE(BSL_SAL_Dump);
    ASSERT_TRUE(g_injected);
    ASSERT_EQ(g_urlCopies, 1);
    ASSERT_TRUE(urls == NULL);

EXIT:
    STUB_RESTORE(BSL_SAL_Dump);
    HITLS_X509_CertFree(cert);
    BSL_LIST_FREE(urls, FreeUrl);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_GET_EKU_TC001
 * @brief Preserve EKU criticality and OID order across repeated query and cleanup.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_GET_EKU_TC001(Hex *der, int critical, int count, Hex *oids)
{
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_ExtExKeyUsage out = {0};
    BslListNode *node = NULL;
    BSL_Buffer *oid = NULL;
    uint32_t offset, i;

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &cert), 0);
    for (i = 0; i < 2; i++) { /* Query twice, with independent cleanup between queries. */
        ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_EXKUSAGE, &out, sizeof(out)), 0);
        ASSERT_EQ(out.critical, critical);
        ASSERT_EQ(BSL_LIST_COUNT(out.oidList), count);
        offset = 0;
        for (node = BSL_LIST_FirstNode(out.oidList); node != NULL; node = BSL_LIST_GetNextNode(out.oidList, node)) {
            oid = BSL_LIST_GetData(node);
            ASSERT_TRUE(offset + oid->dataLen <= oids->len);
            ASSERT_COMPARE("OID", oid->data, oid->dataLen, oids->x + offset, oid->dataLen);
            offset += oid->dataLen;
        }
        ASSERT_EQ(offset, oids->len);
        HITLS_X509_ClearExtendedKeyUsage(&out);
        ASSERT_TRUE(out.oidList == NULL);
    }

EXIT:
    HITLS_X509_ClearExtendedKeyUsage(&out);
    HITLS_X509_CertFree(cert);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_GET_EKU_TC002
 * @brief Reject absent EKU, NULL pointers and incorrect output sizes.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_GET_EKU_TC002(Hex *der, Hex *noEkuDer)
{
    HITLS_X509_Cert *cert = NULL, *noEku = NULL;
    HITLS_X509_ExtExKeyUsage eku = {0};
    union { HITLS_X509_ExtExKeyUsage align; uint8_t bytes[sizeof(eku) + 1]; } out, before;

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &cert), 0);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)noEkuDer, &noEku), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(noEku, HITLS_X509_EXT_GET_EXKUSAGE, &eku, sizeof(eku)),
        HITLS_X509_ERR_EXT_NOT_FOUND);
    ASSERT_TRUE(eku.oidList == NULL);

    memset(&out, 0xa5, sizeof(out)); /* 0xa5: unchanged-output sentinel. */
    before = out;
    ASSERT_EQ(HITLS_X509_CertCtrl(NULL, HITLS_X509_EXT_GET_EXKUSAGE, &out, sizeof(eku)), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_EXKUSAGE, NULL, sizeof(eku)), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_EXKUSAGE, &out, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_EXKUSAGE, &out, sizeof(eku) - 1),
        HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_EXKUSAGE, &out, sizeof(eku) + 1),
        HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_COMPARE("output", &out, sizeof(out), &before, sizeof(before));

EXIT:
    HITLS_X509_ClearExtendedKeyUsage(&eku);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(noEku);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_PARSE_NONCE_EXT_TC001
 * @brief Reject empty, oversized, trailing or truncated Nonce encodings.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_PARSE_NONCE_EXT_TC001(Hex *der, int expectedRet)
{
    HITLS_OCSP_Req *req = NULL;
    BSL_Buffer out = {0};

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, &out, sizeof(out)), expectedRet);
    ASSERT_TRUE(out.data == NULL);
    ASSERT_EQ(out.dataLen, 0);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_VERIFY_CHAIN_TC001
 * @brief Preserve the original retained chain across request and response verification.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_VERIFY_CHAIN_TC001(Hex *reqDer, Hex *respDer)
{
    HITLS_X509_Cert *issuer = NULL, *root = NULL, *cert = NULL;
    HITLS_OCSP_Req *req = NULL;
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    BslList *certs = NULL, *before = NULL, *after = NULL;
    BslListNode *node = NULL;
    BSL_Buffer encoded = {0};
    int32_t keep = 1;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)reqDer, &req), 0);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)respDer, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, MISC_ISSUER, &issuer), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, MISC_ROOT, &root), 0);
    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(certs != NULL && store != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, issuer, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, (void *)&g_miscUtc, sizeof(g_miscUtc)), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, 0), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_KEEP_CERT_CHAIN, &keep, sizeof(keep)), 0);

    ASSERT_EQ(HITLS_X509_CertVerify(store, certs), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_CERT_CHAIN, &before, sizeof(before)), 0);
    ASSERT_TRUE(before != NULL);
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, certs, store, 0), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(basic, certs, store, 0), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_CERT_CHAIN, &after, sizeof(after)), 0);
    ASSERT_TRUE(after == before);

    for (node = BSL_LIST_FirstNode(before); node != NULL; node = BSL_LIST_GetNextNode(before, node)) {
        cert = BSL_LIST_GetData(node);
        ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &encoded), 0);
        BSL_SAL_Free(encoded.data);
        encoded = (BSL_Buffer){0};
    }

EXIT:
    BSL_SAL_Free(encoded.data);
    HITLS_OCSP_ReqFree(req);
    HITLS_OCSP_RespFree(resp);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(issuer);
    HITLS_X509_CertFree(root);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_PRINT_TC001
 * @brief Check ordered output lines, field values and unchanged request/response DER.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_PRINT_TC001(char *reqDerPath, char *respDerPath, char *reqExpectPath, char *respExpectPath)
{
#ifndef HITLS_PKI_INFO_OCSP
    (void)reqDerPath;
    (void)respDerPath;
    (void)reqExpectPath;
    (void)respExpectPath;
    SKIP_TEST();
#else
    HITLS_OCSP_Req *req = NULL;
    HITLS_OCSP_Resp *resp = NULL;
    BSL_UIO *reqOut = NULL, *respOut = NULL;
    BSL_Buffer reqDer = {0}, respDer = {0};
    BSL_Buffer beforeReq = {0}, beforeResp = {0}, afterReq = {0}, afterResp = {0};

    TestMemInit();

    ASSERT_EQ(BSL_SAL_ReadFile(reqDerPath, &reqDer.data, &reqDer.dataLen), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &reqDer, &req), 0);
    ASSERT_EQ(BSL_SAL_ReadFile(respDerPath, &respDer.data, &respDer.dataLen), 0);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &respDer, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, req, &beforeReq), 0);
    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, resp, &beforeResp), 0);
    reqOut = BSL_UIO_New(BSL_UIO_MemMethod());
    respOut = BSL_UIO_New(BSL_UIO_MemMethod());
    ASSERT_TRUE(reqOut != NULL && respOut != NULL);

    ASSERT_EQ(HITLS_PKI_PrintCtrl(HITLS_PKI_PRINT_OCSP_REQ, req, sizeof(req), reqOut), 0);
    ASSERT_EQ(HITLS_PKI_PrintCtrl(HITLS_PKI_PRINT_OCSP_RESP, resp, sizeof(resp), respOut), 0);
    ASSERT_EQ(ComparePrint(reqOut, reqExpectPath), 0);
    ASSERT_EQ(ComparePrint(respOut, respExpectPath), 0);

    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, req, &afterReq), 0);
    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, resp, &afterResp), 0);
    ASSERT_COMPARE("request", beforeReq.data, beforeReq.dataLen, afterReq.data, afterReq.dataLen);
    ASSERT_COMPARE("response", beforeResp.data, beforeResp.dataLen, afterResp.data, afterResp.dataLen);

EXIT:
    HITLS_OCSP_ReqFree(req);
    HITLS_OCSP_RespFree(resp);
    BSL_UIO_Free(reqOut);
    BSL_UIO_Free(respOut);
    BSL_SAL_Free(beforeReq.data);
    BSL_SAL_Free(beforeResp.data);
    BSL_SAL_Free(afterReq.data);
    BSL_SAL_Free(afterResp.data);
    BSL_SAL_Free(reqDer.data);
    BSL_SAL_Free(respDer.data);
    BSL_ERR_ClearError();
#endif
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_GET_OCSP_URL_TC004
 * @brief Sweep AIA, TLS Feature and EKU query allocations and retry on the same certificate.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_GET_OCSP_URL_TC004(Hex *certDer, Hex *errors)
{
#ifndef HITLS_CRYPTO_RAND_CB
    (void)certDer;
    (void)errors;
    SKIP_TEST();
#else
    uint32_t offset = 0;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);
    /* Initialize the error stack before entering allocation-counting scopes. */
    ASSERT_EQ(HITLS_OCSP_CheckNonce(NULL, NULL, NULL), HITLS_OCSP_ERR_NULL_POINTER);
    memset(g_newNonce, 0xff, sizeof(g_newNonce)); /* Deterministic new Nonce bytes. */
    STUB_REPLACE(BSL_SAL_SysTimeGet, MiscTime);
    STUB_REPLACE(CRYPT_EAL_Randbytes, MiscRandom);
    CRYPT_EAL_SetRandCallBackEx(MiscRandomEx);
    g_faultNumber = 0;

    ASSERT_EQ(AllocSweep(ALLOC_AIA, NULL, NULL, certDer, NULL, NULL, errors, &offset), 0);
    ASSERT_EQ(AllocSweep(ALLOC_TLSFEATURE, NULL, NULL, certDer, NULL, NULL, errors, &offset), 0);
    ASSERT_EQ(AllocSweep(ALLOC_EKU, NULL, NULL, certDer, NULL, NULL, errors, &offset), 0);
    ASSERT_EQ(offset, errors->len);
    printf("FAULT_TOTAL %u\n", g_faultNumber);

EXIT:
    STUB_RESTORE(BSL_SAL_Malloc);
    STUB_RESTORE(BSL_SAL_SysTimeGet);
    STUB_RESTORE(CRYPT_EAL_Randbytes);
    CRYPT_EAL_SetRandCallBackEx(NULL);
    TestRandDeInit();
    BSL_ERR_ClearError();
#endif
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CODEC_ALLOC_TC001
 * @brief Sweep request/response parser and encoder allocations; preserve original inputs.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CODEC_ALLOC_TC001(Hex *reqDer, Hex *respDer, Hex *chainErrors, Hex *directErrors,
    Hex *chainLockErrors, Hex *directLockErrors)
{
#ifdef HITLS_ATOMIC_THREAD_LOCK
    /* Reference-count locks add allocations when parsing embedded certificates. */
    chainErrors = chainLockErrors;
    directErrors = directLockErrors;
#else
    (void)chainLockErrors;
    (void)directLockErrors;
#endif
#ifdef HITLS_CRYPTO_KEY_DECODE_CHAIN
    Hex *errors = chainErrors;
    (void)directErrors;
#else
    Hex *errors = directErrors;
    (void)chainErrors;
#endif
#ifndef HITLS_CRYPTO_RAND_CB
    (void)reqDer;
    (void)respDer;
    (void)errors;
    SKIP_TEST();
#else
    uint32_t offset = 0;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);
    /* Initialize the error stack before entering allocation-counting scopes. */
    ASSERT_EQ(HITLS_OCSP_CheckNonce(NULL, NULL, NULL), HITLS_OCSP_ERR_NULL_POINTER);
    memset(g_newNonce, 0xff, sizeof(g_newNonce)); /* Deterministic new Nonce bytes. */
    STUB_REPLACE(BSL_SAL_SysTimeGet, MiscTime);
    STUB_REPLACE(CRYPT_EAL_Randbytes, MiscRandom);
    CRYPT_EAL_SetRandCallBackEx(MiscRandomEx);
    g_faultNumber = 0;

    ASSERT_EQ(AllocSweep(ALLOC_PARSE_REQ, reqDer, respDer, NULL, NULL, NULL, errors, &offset), 0);
    ASSERT_EQ(AllocSweep(ALLOC_PARSE_RESP, reqDer, respDer, NULL, NULL, NULL, errors, &offset), 0);
    ASSERT_EQ(AllocSweep(ALLOC_ENCODE_REQ, reqDer, respDer, NULL, NULL, NULL, errors, &offset), 0);
    ASSERT_EQ(AllocSweep(ALLOC_ENCODE_RESP, reqDer, respDer, NULL, NULL, NULL, errors, &offset), 0);
    ASSERT_EQ(offset, errors->len);
    printf("FAULT_TOTAL %u\n", g_faultNumber);

EXIT:
    STUB_RESTORE(BSL_SAL_Malloc);
    STUB_RESTORE(BSL_SAL_SysTimeGet);
    STUB_RESTORE(CRYPT_EAL_Randbytes);
    CRYPT_EAL_SetRandCallBackEx(NULL);
    TestRandDeInit();
    BSL_ERR_ClearError();
#endif
}
/* END_CASE */
