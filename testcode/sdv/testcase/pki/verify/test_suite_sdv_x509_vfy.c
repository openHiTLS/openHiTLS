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

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include "bsl_sal.h"
#include "bsl_types.h"
#include "bsl_log.h"
#include "bsl_init.h"
#include "hitls_pki_x509.h"
#include "hitls_pki_errno.h"
#include "hitls_x509_store_local.h"
#include "hitls_x509_verify.h"
#include "hitls_cert_local.h"
#include "hitls_crl_local.h"
#include "bsl_list_internal.h"
#include "sal_atomic.h"
#include "crypt_eal_md.h"
#include "crypt_errno.h"
#include "crypt_params_key.h"
#include "bsl_uio.h"
#include "hitls_pki_utils.h"
#include "bsl_asn1.h"
#include "bsl_obj.h"
#include "stub_utils.h"
#include "bsl_err_internal.h"
#include "bsl_err.h"

/* END_HEADER */

#define BUNDLE_TYPE_CERT 0
#define BUNDLE_TYPE_CRL 1
/* ============================================================================
 * Stub Definitions
 * ============================================================================ */
STUB_DEFINE_RET4(int32_t, HITLS_X509_CheckCertTime, HITLS_X509_StoreCtx *, HITLS_X509_Cert *, int32_t, int64_t *);
STUB_DEFINE_RET4(int32_t, HITLS_X509_CrlCtrl, HITLS_X509_Crl *, int32_t, void *, uint32_t);
STUB_DEFINE_RET3(int32_t, BSL_LIST_AddElement, BslList *, void *, BslListPosition);
STUB_DEFINE_VOID1(HITLS_X509_CertFree, HITLS_X509_Cert *);
STUB_DEFINE_RET0(BslUnixTime, BSL_SAL_CurrentSysTimeGet);
STUB_DEFINE_RET3(BslList *, BSL_LIST_Copy, BslList *, BSL_LIST_PFUNC_DUP, BSL_LIST_PFUNC_FREE);
#ifndef HITLS_PKI_X509_VFY_CRL_LITE
STUB_DEFINE_RET2(int32_t, HITLS_X509_ParseIdp, HITLS_X509_ExtEntry *, HITLS_X509_ExtIdp *);
STUB_DEFINE_RET2(int32_t, HITLS_X509_ParseCdp, HITLS_X509_ExtEntry *, HITLS_X509_ExtCdp *);
#endif

static int32_t HITLS_AddCrlToStoreTest(char *path, HITLS_X509_StoreCtx *store, HITLS_X509_Crl **crl);
static uint32_t g_storeCtxDupIdentityAddFailCount = 0;

static int32_t STUB_BSL_LIST_AddElement_StoreDupIdentityFail(BslList *pList, void *pData, BslListPosition enPosition)
{
    if (g_storeCtxDupIdentityAddFailCount++ == 0) {
        (void)pList;
        (void)pData;
        (void)enPosition;
        return BSL_MALLOC_FAIL;
    }
    return get_real_BSL_LIST_AddElement()(pList, pData, enPosition);
}

/* ============================================================================
 * Helper Macros for Verification Callback
 * ============================================================================ */
#ifdef HITLS_PKI_X509_VFY_CB
// Define internal helper and macro needed for stub implementations
static int32_t VerifyCertCbk(HITLS_X509_StoreCtx *storeCtx, HITLS_X509_Cert *cert, int32_t errDepth, int32_t errCode)
{
    if (cert != NULL) {
        storeCtx->curCert = cert;
    }
    if (errDepth >= 0) {
        storeCtx->curDepth = errDepth;
    }
    if (errCode != HITLS_PKI_SUCCESS) {
        storeCtx->error = errCode;
    }
    return storeCtx->verifyCb(errCode, storeCtx);
}

#define VFYCBK_FAIL_IF(cond, storeCtx, cert, depth, err)                 \
    do {                                                                 \
        if (cond) {                                                      \
            int32_t cbkRet = VerifyCertCbk(storeCtx, cert, depth, err);  \
            if (cbkRet != HITLS_PKI_SUCCESS) {                           \
                BSL_ERR_PUSH_ERROR(err);                                 \
                return cbkRet;                                           \
            }                                                            \
        }                                                                \
    } while (0)
#else
// When callback feature is disabled, use simple error checking
#define VFYCBK_FAIL_IF(cond, storeCtx, cert, depth, err)                 \
    do {                                                                 \
        if (cond) {                                                      \
            BSL_ERR_PUSH_ERROR(err);                                     \
            return err;                                                  \
        }                                                                \
    } while (0)
#endif


static HITLS_X509_Store *HITLS_X509_NewStoreMock(void)
{
    HITLS_X509_Store *store = BSL_SAL_Calloc(1, sizeof(HITLS_X509_Store));
    if (store == NULL) {
        return NULL;
    }

    store->certs = BSL_LIST_New(sizeof(HITLS_X509_Cert));
    if (store->certs == NULL) {
        BSL_SAL_Free(store);
        return NULL;
    }

    store->crls = BSL_LIST_New(sizeof(HITLS_X509_Crl));
    if (store->crls == NULL) {
        BSL_SAL_FREE(store->certs);
        BSL_SAL_Free(store);
        return NULL;
    }

#ifdef HITLS_PKI_X509_VFY_LOCATION
    store->caPaths = BSL_LIST_New(sizeof(char *));
    if (store->caPaths == NULL) {
        BSL_SAL_FREE(store->certs);
        BSL_SAL_FREE(store->crls);
        BSL_SAL_Free(store);
        return NULL;
    }
#endif

    if (BSL_SAL_ReferencesInit(&store->references) != BSL_SUCCESS) {
        BSL_SAL_FREE(store->certs);
        BSL_SAL_FREE(store->crls);
#ifdef HITLS_PKI_X509_VFY_LOCATION
        BSL_SAL_FREE(store->caPaths);
#endif
        BSL_SAL_Free(store);
        return NULL;
    }

    if (BSL_SAL_ThreadLockNew(&store->rwLock) != BSL_SUCCESS) {
        BSL_SAL_FREE(store->certs);
        BSL_SAL_FREE(store->crls);
#ifdef HITLS_PKI_X509_VFY_LOCATION
        BSL_SAL_FREE(store->caPaths);
#endif
        BSL_SAL_ReferencesFree(&store->references);
        BSL_SAL_Free(store);
        return NULL;
    }

    return store;
}

static void HITLS_X509_FreeStoreMock(HITLS_X509_Store *store)
{
    if (store == NULL) {
        return;
    }

    int ret = 0;
    (void)BSL_SAL_AtomicDownReferences(&store->references, &ret);
    if (ret > 0) {
        return;
    }

    (void)BSL_SAL_ThreadWriteLock(store->rwLock);
    BSL_LIST_FREE(store->certs, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    BSL_LIST_FREE(store->crls, (BSL_LIST_PFUNC_FREE)HITLS_X509_CrlFree);
#ifdef HITLS_PKI_X509_VFY_LOCATION
    BSL_LIST_FREE(store->caPaths, (BSL_LIST_PFUNC_FREE)BSL_SAL_Free);
#endif
    (void)BSL_SAL_ThreadUnlock(store->rwLock);

    BSL_SAL_ThreadLockFree(store->rwLock);
    BSL_SAL_ReferencesFree(&store->references);
    BSL_SAL_Free(store);
}

void HITLS_X509_FreeStoreCtxMock(HITLS_X509_StoreCtx *ctx)
{
    if (ctx == NULL) {
        return;
    }

    int ret = 0;
    (void)BSL_SAL_AtomicDownReferences(&ctx->references, &ret);
    if (ret > 0) {
        return;
    }

#ifdef HITLS_CRYPTO_SM2
    BSL_SAL_FREE(ctx->verifyParam.sm2UserId.data);
#endif
#ifdef HITLS_PKI_X509_VFY_IDENTITY
    BSL_LIST_FREE(ctx->verifyParam.hostnames, (BSL_LIST_PFUNC_FREE)BSL_SAL_Free);
    BSL_SAL_FREE(ctx->verifyParam.ip);
    BSL_SAL_FREE(ctx->verifyParam.peername);
#endif

    HITLS_X509_FreeStoreMock(ctx->store);
    BSL_SAL_ReferencesFree(&ctx->references);
    BSL_SAL_Free(ctx);
}
#ifdef HITLS_PKI_X509_VFY_CB
static int32_t HITLS_X509_VerifyCbkMock(int32_t errcode, HITLS_X509_StoreCtx *storeCtx)
{
    (void)storeCtx;
    return errcode;
}
#endif

HITLS_X509_StoreCtx *HITLS_X509_NewStoreCtxMock(void)
{
    HITLS_X509_StoreCtx *ctx = BSL_SAL_Calloc(1, sizeof(HITLS_X509_StoreCtx));
    if (ctx == NULL) {
        return NULL;
    }

    ctx->store = HITLS_X509_NewStoreMock();
    if (ctx->store == NULL) {
        BSL_SAL_Free(ctx);
        return NULL;
    }

    if (BSL_SAL_ReferencesInit(&(ctx->references)) != BSL_SUCCESS) {
        HITLS_X509_FreeStoreMock(ctx->store);
        BSL_SAL_Free(ctx);
        return NULL;
    }

    ctx->verifyParam.maxDepth = 20;
    ctx->verifyParam.securityBits = 128;
    ctx->verifyParam.flags |= HITLS_X509_VFY_FLAG_CRL_ALL;
    ctx->verifyParam.flags |= HITLS_X509_VFY_FLAG_SECBITS;
#ifdef HITLS_PKI_X509_VFY_CB
    ctx->verifyCb = HITLS_X509_VerifyCbkMock;
#endif
    return ctx;
}



static int32_t HITLS_BuildChain(BslList *list, int type, char *path1, char *path2, char *path3, char *path4,
                                char *path5)
{
    int32_t ret;
    char *path[] = {path1, path2, path3, path4, path5};
    for (size_t i = 0; i < sizeof(path) / sizeof(path[0]); i++) {
        if (path[i] == NULL) {
            continue;
        }
        if (type == 0) { // cert
            HITLS_X509_Cert *cert = NULL;
            ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path[i], &cert);
            if (ret != HITLS_PKI_SUCCESS) {
                return ret;
            }
            ret = BSL_LIST_AddElement(list, cert, BSL_LIST_POS_END);
            if (ret != BSL_SUCCESS) {
                return ret;
            }
        } else { // crl
            HITLS_X509_Crl *crl = NULL;
            ret = HITLS_X509_CrlParseFile(BSL_FORMAT_ASN1, path[i], &crl);
            if (ret != HITLS_PKI_SUCCESS) {
                return ret;
            }
            ret = BSL_LIST_AddElement(list, crl, BSL_LIST_POS_END);
            if (ret != BSL_SUCCESS) {
                return ret;
            }
        }
    }
    return ret;
}

static int32_t HITLS_AddBundlePemToChain(BslList **list, int type, char *path)
{
    int32_t ret;
    BslList *tmpList = NULL;
    if (type == BUNDLE_TYPE_CERT) {
        ret = HITLS_X509_CertParseBundleFile(BSL_FORMAT_PEM, path, &tmpList);
    } else {
        ret = HITLS_X509_CrlParseBundleFile(BSL_FORMAT_PEM, path, &tmpList);
    }
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    if (*list != NULL) {
        if (type == BUNDLE_TYPE_CERT) {
            BSL_LIST_FREE(*list, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
        } else {
            BSL_LIST_FREE(*list, (BSL_LIST_PFUNC_FREE)HITLS_X509_CrlFree);
        }
    }
    *list = tmpList;
    return HITLS_PKI_SUCCESS;
}

static int32_t HITLS_LoadBundlePemToStoreCrl(HITLS_X509_StoreCtx *storeCtx, char *path)
{
    int32_t ret;
    BslList *tmpList = NULL;

    ret = HITLS_X509_CrlParseBundleFile(BSL_FORMAT_PEM, path, &tmpList);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }

    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_CLEAR_CRL, NULL, 0);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_LIST_FREE(tmpList, (BSL_LIST_PFUNC_FREE)HITLS_X509_CrlFree);
        return ret;
    }

    for (BslListNode *node = BSL_LIST_FirstNode(tmpList); node != NULL; node = BSL_LIST_GetNextNode(tmpList, node)) {
        HITLS_X509_Crl *crl = (HITLS_X509_Crl *)BSL_LIST_GetData(node);
        ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_CRL, crl, sizeof(HITLS_X509_Crl));
        if (ret != HITLS_PKI_SUCCESS) {
            BSL_LIST_FREE(tmpList, (BSL_LIST_PFUNC_FREE)HITLS_X509_CrlFree);
            return ret;
        }
    }

    BSL_LIST_FREE(tmpList, (BSL_LIST_PFUNC_FREE)HITLS_X509_CrlFree);
    return HITLS_PKI_SUCCESS;
}

/* BEGIN_CASE */
void SDV_X509_STORE_VFY_PARAM_EXR_FUNC_TC001(char *path1, char *path2, char *path3, int secBits, int exp)
{
    int ret;
    TestMemInit();
    HITLS_X509_StoreCtx *storeCtx = NULL;
    storeCtx = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(storeCtx, NULL);
    storeCtx->verifyParam.securityBits = secBits;
    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ret = HITLS_BuildChain(chain, 0, path1, path2, path3, NULL, NULL);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_X509_VerifyParamAndExt(storeCtx, chain);
    ASSERT_EQ(ret, exp);
    if (exp == HITLS_PKI_SUCCESS) {
        ASSERT_TRUE(TestIsErrStackEmpty());
    }
EXIT:
    HITLS_X509_FreeStoreCtxMock(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_VFY_CRL_FUNC_TC001(int type, int expResult, char *path1, char *path2, char *path3, char *crl1,
                                       char *crl2)
{
    int ret;
    HITLS_X509_Crl *tmpcrl = NULL;
    HITLS_X509_Crl *tmpcrl2 = NULL;
    TestMemInit();
    HITLS_X509_StoreCtx *storeCtx = NULL;
    storeCtx = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(storeCtx, NULL);
    if (type == 1) {
        storeCtx->verifyParam.flags ^= HITLS_X509_VFY_FLAG_CRL_ALL;
        storeCtx->verifyParam.flags |= HITLS_X509_VFY_FLAG_CRL_DEV;
    }

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ret = HITLS_BuildChain(chain, 0, path1, path2, path3, NULL, NULL);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = HITLS_AddCrlToStoreTest(crl1, storeCtx, &tmpcrl);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    if (crl2 != NULL) {
        ret = HITLS_AddCrlToStoreTest(crl2, storeCtx, &tmpcrl2);
    }
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = HITLS_X509_VerifyCrl(storeCtx, chain, NULL);
    ASSERT_EQ(ret, expResult);
    if (ret == HITLS_PKI_SUCCESS) {
        ASSERT_TRUE(TestIsErrStackEmpty());
    }
    storeCtx->verifyParam.flags |= HITLS_X509_VFY_FLAG_CRL_LITE;
    ret = HITLS_X509_VerifyCrl(storeCtx, chain, NULL);
    ASSERT_EQ(ret, expResult);
    if (ret == HITLS_PKI_SUCCESS) {
        ASSERT_TRUE(TestIsErrStackEmpty());
    }
EXIT:
    HITLS_X509_CrlFree(tmpcrl);
    HITLS_X509_CrlFree(tmpcrl2);
    HITLS_X509_FreeStoreCtxMock(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_VFY_CRL_EXTENDED_FUNC_TC001(int expResult, char *certPath, char *crlPath)
{
#ifdef HITLS_PKI_X509_VFY_CRL_LITE
    (void)expResult;
    (void)certPath;
    (void)crlPath;
    SKIP_TEST();
#else
    int ret;
    TestMemInit();
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(storeCtx, NULL);
    storeCtx->verifyParam.flags |= HITLS_X509_VFY_FLAG_CRL_USE_DELTA;
    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ret = HITLS_AddBundlePemToChain(&chain, BUNDLE_TYPE_CERT, certPath);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_LoadBundlePemToStoreCrl(storeCtx, crlPath);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    int64_t timeval = 1781481600; /* 2026-06-15 00:00:00 UTC */
    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_TIME, &timeval, sizeof(timeval));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    storeCtx->certChain = chain;
    ret = HITLS_X509_VerifyCrl(storeCtx, chain, &timeval);
    ASSERT_EQ(ret, expResult);
    if (ret == HITLS_PKI_SUCCESS) {
        ASSERT_TRUE(TestIsErrStackEmpty());
    }
EXIT:
    HITLS_X509_FreeStoreCtxMock(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
#endif
}
/* END_CASE */

#ifndef HITLS_PKI_X509_VFY_CRL_LITE
static uint32_t g_cdpParseCalls;

static int32_t CdpCountParseCalls(HITLS_X509_ExtEntry *entry, HITLS_X509_ExtCdp *cdp)
{
    g_cdpParseCalls++;
    return get_real_HITLS_X509_ParseCdp()(entry, cdp);
}

static BslList *g_cdpIssuer;
static int32_t g_cdpCopies;
static int32_t g_cdpFailCopy;
static uint32_t g_cdpIdpCalls;
#ifdef HITLS_PKI_X509_VFY_CB
static uint32_t g_cdpScopeCallbackCalls;

static int32_t CdpScopeCallback(int32_t err, HITLS_X509_StoreCtx *ctx)
{
    (void)ctx;
    if (err == HITLS_X509_ERR_VFY_DIFFERENT_CRL_SCOPE) {
        g_cdpScopeCallbackCalls++;
    }
    return err;
}

static int32_t g_cdpCallbackMode;
static uint32_t g_cdpCallbackCalls;

static int32_t CdpLimitCallback(int32_t err, HITLS_X509_StoreCtx *ctx)
{
    (void)ctx;
    if (err == HITLS_X509_ERR_CRLDP_RELATIVE_NAMES_EXCEEDED || err == BSL_MALLOC_FAIL) {
        g_cdpCallbackCalls++;
        return g_cdpCallbackMode == 2 ? HITLS_PKI_SUCCESS : err;
    }
    return err;
}
#endif

static BslList *CdpIssuerCopy(BslList *src, BSL_LIST_PFUNC_DUP dup, BSL_LIST_PFUNC_FREE freeFunc)
{
    if (src == g_cdpIssuer && ++g_cdpCopies == g_cdpFailCopy) {
        return NULL;
    }
    return get_real_BSL_LIST_Copy()(src, dup, freeFunc);
}

static int32_t CdpCountIdpCalls(HITLS_X509_ExtEntry *entry, HITLS_X509_ExtIdp *idp)
{
    g_cdpIdpCalls++;
    return get_real_HITLS_X509_ParseIdp()(entry, idp);
}

static int32_t CdpIdpReasons(HITLS_X509_ExtEntry *entry, HITLS_X509_ExtIdp *idp)
{
    int32_t ret = get_real_HITLS_X509_ParseIdp()(entry, idp);
    if (ret == HITLS_PKI_SUCCESS) {
        idp->hasReasons = true;
        idp->onlySomeReasons = (g_cdpIdpCalls++ % 2 == 0) ? HITLS_X509_REASON_FLAG_KEY_COMPROMISE :
            (HITLS_X509_REASON_FLAG_ALL & ~HITLS_X509_REASON_FLAG_KEY_COMPROMISE);
    }
    return ret;
}
#endif

/* @
 * @test SDV_X509_STORE_VFY_CDP_NAMES_TC001
 * @brief Check relative distribution point limits, callback handling and name reuse.
 * @precon Full CRL verification and existing relative-name fixtures are available.
 * @expect Boundary names match across CRLs and reason rounds; errors are preserved.
 @ */
/* BEGIN_CASE */
void SDV_X509_STORE_VFY_CDP_NAMES_TC001(int names, int skippedNames, int callbackMode, int failCopy, int expected)
{
/* The STUB interposition cannot intercept a callback registered in the same
 * source file as its definition on macOS, so the call counters stay zero. */
#if defined(HITLS_PKI_X509_VFY_CRL_LITE) || defined(__APPLE__)
    (void)names;
    (void)skippedNames;
    (void)callbackMode;
    (void)failCopy;
    (void)expected;
    SKIP_TEST();
#else
#ifndef HITLS_PKI_X509_VFY_CB
    if (callbackMode != 0) {
        SKIP_TEST();
    }
#endif
    TestMemInit();
    HITLS_X509_StoreCtx *storeCtx = NULL;
    BslList *chain = NULL;
    HITLS_X509_ExtEntry *cdpEntry = NULL;
    BSL_ASN1_Buffer original = {0};
    uint8_t *encoded = NULL;
    bool extraRef = false;
    HITLS_X509_Crl *crl = NULL;
    storeCtx = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(storeCtx, NULL);
    storeCtx->verifyParam.flags = HITLS_X509_VFY_FLAG_CRL_DEV;
    ASSERT_EQ(HITLS_AddBundlePemToChain(&chain, BUNDLE_TYPE_CERT,
        "../testdata/cert/test_for_crl/crl_verify/cases/case21/certs.pem"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_LoadBundlePemToStoreCrl(storeCtx,
        "../testdata/cert/test_for_crl/crl_verify/cases/case21/crls.pem"), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *cert = BSL_LIST_GetData(BSL_LIST_FirstNode(chain));
    for (BslListNode *node = BSL_LIST_FirstNode(cert->tbs.ext.extList); node != NULL;
        node = BSL_LIST_GetNextNode(cert->tbs.ext.extList, node)) {
        HITLS_X509_ExtEntry *entry = node->data;
        if (entry->cid == BSL_CID_CE_CRLDISTRIBUTIONPOINTS) {
            cdpEntry = entry;
            break;
        }
    }
    ASSERT_NE(cdpEntry, NULL);
    original = cdpEntry->extnValue;
    ASSERT_TRUE(original.len > 2 && original.buff[0] == 0x30 && original.buff[1] < 0x80);
    ASSERT_EQ(original.buff[1], original.len - 2);
    /* Include a fullname slot before the relative names to check parallel indexing. */
    const uint8_t fullDp[] = {0x30, 0x07, 0xa0, 0x05, 0xa0, 0x03, 0x86, 0x01, 'x'};
    /* cRLIssuer containing directoryName CN=x. */
    const uint8_t crlIssuer[] = {
        0xa2, 0x10, 0xa4, 0x0e, 0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08,
        0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 'x'
    };
    uint32_t pointLen = original.len - 2;
    ASSERT_TRUE(pointLen >= 2 && original.buff[2] == 0x30 && original.buff[3] == pointLen - 2);
    ASSERT_TRUE(pointLen - 2 + sizeof(crlIssuer) < 0x80);
    uint32_t skippedPointLen = pointLen + sizeof(crlIssuer);
    uint32_t payloadLen = sizeof(fullDp) + pointLen * names + skippedPointLen * skippedNames;
    ASSERT_TRUE(payloadLen > 255 && payloadLen < 65536);
    encoded = BSL_SAL_Malloc(payloadLen + 4);
    ASSERT_NE(encoded, NULL);
    encoded[0] = 0x30;
    encoded[1] = 0x82;
    encoded[2] = (uint8_t)(payloadLen >> 8);
    encoded[3] = (uint8_t)payloadLen;
    memcpy(encoded + 4, fullDp, sizeof(fullDp));
    uint32_t offset = 4 + sizeof(fullDp);
    for (int i = 0; i < skippedNames; i++) {
        memcpy(encoded + offset, original.buff + 2, pointLen);
        encoded[offset + 1] = (uint8_t)(skippedPointLen - 2);
        memcpy(encoded + offset + pointLen, crlIssuer, sizeof(crlIssuer));
        offset += skippedPointLen;
    }
    for (int i = 0; i < names; i++) {
        memcpy(encoded + offset, original.buff + 2, pointLen);
        offset += pointLen;
    }
    cdpEntry->extnValue.buff = encoded;
    cdpEntry->extnValue.len = payloadLen + 4;
    crl = BSL_LIST_GetData(BSL_LIST_FirstNode(storeCtx->store->crls));
    int ref = 0;
    ASSERT_EQ(HITLS_X509_CrlCtrl(crl, HITLS_X509_REF_UP, &ref, sizeof(ref)), HITLS_PKI_SUCCESS);
    extraRef = true;
    ASSERT_EQ(BSL_LIST_AddElement(storeCtx->store->crls, crl, BSL_LIST_POS_END), HITLS_PKI_SUCCESS);
    extraRef = false;
    g_cdpIssuer = cert->tbs.issuerName;
    g_cdpCopies = 0;
    g_cdpIdpCalls = 0;
    g_cdpFailCopy = failCopy;
#ifdef HITLS_PKI_X509_VFY_CB
    g_cdpCallbackMode = callbackMode;
    g_cdpCallbackCalls = 0;
    if (callbackMode != 0) {
        storeCtx->verifyCb = CdpLimitCallback;
    }
#endif
    int64_t timeval = 1781481600;
    STUB_REPLACE(BSL_LIST_Copy, CdpIssuerCopy);
    STUB_REPLACE(HITLS_X509_ParseIdp, CdpIdpReasons);
    ASSERT_EQ(HITLS_X509_VerifyCrl(storeCtx, chain, &timeval), expected);
    ASSERT_EQ(g_cdpCopies, names > 16 ? 0 : (failCopy > 0 ? failCopy : names));
    if (expected == HITLS_PKI_SUCCESS) {
        ASSERT_TRUE(TestIsErrStackEmpty());
    }
    if (names > 16 && expected != HITLS_PKI_SUCCESS) {
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_X509_ERR_CRLDP_RELATIVE_NAMES_EXCEEDED);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_PKI_SUCCESS);
    }
    if (names <= 16 && failCopy == 0) {
        ASSERT_EQ(g_cdpIdpCalls, 4);
        ASSERT_TRUE(TestIsErrStackEmpty());
    }
    if (failCopy > 0) {
        ASSERT_EQ(g_cdpIdpCalls, 1);
        if (expected != HITLS_PKI_SUCCESS) {
            ASSERT_EQ(BSL_ERR_GetLastError(), BSL_MALLOC_FAIL);
            ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_PKI_SUCCESS);
        }
    }
#ifdef HITLS_PKI_X509_VFY_CB
    ASSERT_EQ(g_cdpCallbackCalls, callbackMode == 0 ? 0 : 1);
#endif
EXIT:
    STUB_RESTORE(BSL_LIST_Copy);
    STUB_RESTORE(HITLS_X509_ParseIdp);
    if (cdpEntry != NULL && original.buff != NULL) {
        cdpEntry->extnValue = original;
    }
    if (extraRef) {
        HITLS_X509_CrlFree(crl);
    }
    BSL_SAL_Free(encoded);
    HITLS_X509_FreeStoreCtxMock(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
#endif
}
/* END_CASE */

/* @
 * @test SDV_X509_STORE_VFY_CDP_PARSE_ERROR_TC001
 * @brief Parse malformed CDP once and preserve scope error handling.
 * @precon Full CRL verification and a certificate with a CDP extension are available.
 * @expect CDP is parsed once; the format error follows the scope error path.
 @ */
/* BEGIN_CASE */
void SDV_X509_STORE_VFY_CDP_PARSE_ERROR_TC001(void)
{
#if defined(HITLS_PKI_X509_VFY_CRL_LITE) || defined(__APPLE__)
    SKIP_TEST();
#else
    TestMemInit();
    HITLS_X509_StoreCtx *storeCtx = NULL;
    BslList *chain = NULL;
    HITLS_X509_Crl *crl = NULL;
    bool extraRef = false;
    HITLS_X509_ExtEntry *cdpEntry = NULL;
    uint8_t originalTag = 0;
    storeCtx = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(storeCtx, NULL);
    storeCtx->verifyParam.flags = HITLS_X509_VFY_FLAG_CRL_DEV;
    ASSERT_EQ(HITLS_AddBundlePemToChain(&chain, BUNDLE_TYPE_CERT,
        "../testdata/cert/test_for_crl/crl_verify/cases/case21/certs.pem"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_LoadBundlePemToStoreCrl(storeCtx,
        "../testdata/cert/test_for_crl/crl_verify/cases/case21/crls.pem"), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *cert = BSL_LIST_GetData(BSL_LIST_FirstNode(chain));
    for (BslListNode *node = BSL_LIST_FirstNode(cert->tbs.ext.extList); node != NULL;
        node = BSL_LIST_GetNextNode(cert->tbs.ext.extList, node)) {
        HITLS_X509_ExtEntry *entry = node->data;
        if (entry->cid == BSL_CID_CE_CRLDISTRIBUTIONPOINTS) {
            cdpEntry = entry;
            break;
        }
    }
    ASSERT_NE(cdpEntry, NULL);
    ASSERT_TRUE(cdpEntry->extnValue.len > 0);
    originalTag = cdpEntry->extnValue.buff[0];
    cdpEntry->extnValue.buff[0] = 0x31;
    crl = BSL_LIST_GetData(BSL_LIST_FirstNode(storeCtx->store->crls));
    int ref = 0;
    ASSERT_EQ(HITLS_X509_CrlCtrl(crl, HITLS_X509_REF_UP, &ref, sizeof(ref)), HITLS_PKI_SUCCESS);
    extraRef = true;
    ASSERT_EQ(BSL_LIST_AddElement(storeCtx->store->crls, crl, BSL_LIST_POS_END), HITLS_PKI_SUCCESS);
    extraRef = false;
    g_cdpParseCalls = 0;
    g_cdpIdpCalls = 0;
#ifdef HITLS_PKI_X509_VFY_CB
    g_cdpScopeCallbackCalls = 0;
    storeCtx->verifyCb = CdpScopeCallback;
#endif
    STUB_REPLACE(HITLS_X509_ParseCdp, CdpCountParseCalls);
    STUB_REPLACE(HITLS_X509_ParseIdp, CdpCountIdpCalls);
    int64_t timeval = 1781481600;
    int32_t expected = HITLS_X509_ERR_VFY_DIFFERENT_CRL_SCOPE;
    ASSERT_EQ(HITLS_X509_VerifyCrl(storeCtx, chain, &timeval), expected);
    ASSERT_EQ(g_cdpParseCalls, 1);
    ASSERT_EQ(g_cdpIdpCalls, 2);
    ASSERT_EQ(BSL_ERR_PeekLastError(), expected);
#ifdef HITLS_PKI_X509_VFY_CB
    ASSERT_EQ(g_cdpScopeCallbackCalls, 1);
#endif
EXIT:
    STUB_RESTORE(HITLS_X509_ParseIdp);
    STUB_RESTORE(HITLS_X509_ParseCdp);
    if (cdpEntry != NULL && originalTag != 0) {
        cdpEntry->extnValue.buff[0] = originalTag;
    }
    if (extraRef) {
        HITLS_X509_CrlFree(crl);
    }
    HITLS_X509_FreeStoreCtxMock(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_VFY_CRL_TIME_ERR_FUNC_TC001(int expResult, int verifyTime, char *certPath, char *crlPath)
{
#ifdef HITLS_PKI_X509_VFY_CRL_LITE
    (void)expResult;
    (void)verifyTime;
    (void)certPath;
    (void)crlPath;
    SKIP_TEST();
#else
    int ret;
    TestMemInit();
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(storeCtx, NULL);
    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ret = HITLS_AddBundlePemToChain(&chain, BUNDLE_TYPE_CERT, certPath);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_LoadBundlePemToStoreCrl(storeCtx, crlPath);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    int64_t timeval = verifyTime;
    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_TIME, &timeval, sizeof(timeval));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    storeCtx->certChain = chain;
    ret = HITLS_X509_VerifyCrl(storeCtx, chain, &timeval);
    ASSERT_EQ(ret, expResult);
EXIT:
    HITLS_X509_FreeStoreCtxMock(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
#endif
}
/* END_CASE */

#ifndef HITLS_PKI_X509_VFY_CRL_LITE
static int32_t STUB_HITLS_X509_CrlCtrl_MalformedDelta(HITLS_X509_Crl *crl, int32_t cmd, void *val, uint32_t valLen)
{
    if (cmd == HITLS_X509_EXT_GET_DELTA_CRL) {
        return HITLS_X509_ERR_EXT_CRLNUMBER;
    }
    real_HITLS_X509_CrlCtrl_func_t realFunc = get_real_HITLS_X509_CrlCtrl();
    if (realFunc != NULL) {
        return realFunc(crl, cmd, val, valLen);
    }
    return HITLS_X509_ERR_EXT_NOT_FOUND;
}
#endif /* HITLS_PKI_X509_VFY_CRL_LITE */

/* BEGIN_CASE */
void SDV_X509_STORE_VFY_CRL_MALFORMED_DELTA_FUNC_TC001(char *certPath, char *crlPath)
{
#ifdef HITLS_PKI_X509_VFY_CRL_LITE
    (void)certPath;
    (void)crlPath;
    SKIP_TEST();
#else
    int ret;
    TestMemInit();
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(storeCtx, NULL);
    storeCtx->verifyParam.flags |= HITLS_X509_VFY_FLAG_CRL_USE_DELTA;
    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ret = HITLS_AddBundlePemToChain(&chain, BUNDLE_TYPE_CERT, certPath);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_LoadBundlePemToStoreCrl(storeCtx, crlPath);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    int64_t timeval = 1781481600; /* 2026-06-15 00:00:00 UTC */
    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_TIME, &timeval, sizeof(timeval));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    storeCtx->certChain = chain;
    STUB_REPLACE(HITLS_X509_CrlCtrl, STUB_HITLS_X509_CrlCtrl_MalformedDelta);
    ret = HITLS_X509_VerifyCrl(storeCtx, chain, &timeval);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_CRL_NOT_FOUND);
EXIT:
    STUB_RESTORE(HITLS_X509_CrlCtrl);
    HITLS_X509_FreeStoreCtxMock(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
#endif
}
/* END_CASE */

/* @
 * @test SDV_X509_STORE_VFY_CRL_LITE_CERT_CDP_CRITICAL_FUNC_TC001
 * @spec -
 * @title Test CRL lite mode rejects a critical certificate CRLDistributionPoints extension.
 * @precon One certificate fixture contains a critical CRLDistributionPoints extension.
 * @brief
 * 1.Create a mock store context and certificate chain from the input certificate fixture.
 * 2.Clear the security-bits verification flag so the fixture does not fail before extension checking.
 * 3.In non-lite builds, call HITLS_X509_VerifyParamAndExt in full mode first and expect success.
 * 4.Enable CRL lite mode when runtime flag switching is required.
 * 5.Call HITLS_X509_VerifyParamAndExt again in CRL lite mode.
 * @expect
 * 1.After the security-bits precheck is cleared, full mode accepts the supported certificate extension set.
 * 2.CRL lite mode returns HITLS_X509_ERR_PROCESS_CRITICALEXT for critical CRLDistributionPoints.
 * @prior nan
 * @auto FALSE
 @ */
/* BEGIN_CASE */
void SDV_X509_STORE_VFY_CRL_LITE_CERT_CDP_CRITICAL_FUNC_TC001(char *certPath)
{
    int32_t ret;
    int64_t clrSec = (int64_t)HITLS_X509_VFY_FLAG_SECBITS;
    TestMemInit();
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(storeCtx, NULL);
    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ret = HITLS_BuildChain(chain, 0, certPath, NULL, NULL, NULL, NULL);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrSec, sizeof(clrSec));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

#ifndef HITLS_PKI_X509_VFY_CRL_LITE
    ret = HITLS_X509_VerifyParamAndExt(storeCtx, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    storeCtx->verifyParam.flags |= HITLS_X509_VFY_FLAG_CRL_LITE;
#endif

    ret = HITLS_X509_VerifyParamAndExt(storeCtx, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_PROCESS_CRITICALEXT);
EXIT:
    HITLS_X509_FreeStoreCtxMock(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* @
 * @test SDV_X509_STORE_VFY_CRL_LITE_CRL_IDP_CRITICAL_FUNC_TC001
 * @spec -
 * @title Test CRL lite mode rejects a single CRL with critical IssuingDistributionPoint.
 * @precon One certificate bundle and one CRL bundle share the same issuer, and the CRL carries a critical
 *          IssuingDistributionPoint extension.
 * @brief
 * 1.Create a mock store context and load the certificate bundle and CRL bundle.
 * 2.Set a fixed verification time that is inside the certificate and CRL validity window.
 * 3.In non-lite builds, call HITLS_X509_VerifyCrl in full mode first and expect success.
 * 4.Enable CRL lite mode when runtime flag switching is required.
 * 5.Call HITLS_X509_VerifyCrl again in CRL lite mode.
 * @expect
 * 1.Full mode verifies the single CRL successfully.
 * 2.CRL lite mode returns HITLS_X509_ERR_PROCESS_CRITICALEXT for critical IssuingDistributionPoint.
 * @prior nan
 * @auto FALSE
 @ */
/* BEGIN_CASE */
void SDV_X509_STORE_VFY_CRL_LITE_CRL_IDP_CRITICAL_FUNC_TC001(char *certPath, char *crlPath)
{
    int32_t ret;
    TestMemInit();
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(storeCtx, NULL);
    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ret = HITLS_AddBundlePemToChain(&chain, BUNDLE_TYPE_CERT, certPath);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_LoadBundlePemToStoreCrl(storeCtx, crlPath);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    int64_t timeval = 1781481600; /* 2026-06-15 00:00:00 UTC */
    storeCtx->certChain = chain;

#ifndef HITLS_PKI_X509_VFY_CRL_LITE
    ret = HITLS_X509_VerifyCrl(storeCtx, chain, &timeval);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    storeCtx->verifyParam.flags |= HITLS_X509_VFY_FLAG_CRL_LITE;
#endif

    ret = HITLS_X509_VerifyCrl(storeCtx, chain, &timeval);
    ASSERT_EQ(ret, HITLS_X509_ERR_PROCESS_CRITICALEXT);
EXIT:
    HITLS_X509_FreeStoreCtxMock(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* @
 * @test SDV_X509_STORE_VFY_CRL_LITE_CRL_DELTA_CRITICAL_FUNC_TC001
 * @spec -
 * @title Test CRL lite mode rejects a single delta CRL with critical DeltaCRLIndicator.
 * @precon One certificate bundle and one single-CRL bundle share the same issuer, and the CRL carries a critical
 *          DeltaCRLIndicator extension only.
 * @brief
 * 1.Create a mock store context and load the certificate bundle and single delta-CRL bundle.
 * 2.Set a fixed verification time that is inside the generated 10-year certificate and CRL validity window.
 * 3.In non-lite builds, call HITLS_X509_VerifyCrl in full mode first and expect HITLS_X509_ERR_VFY_CRL_NOT_FOUND,
 *   because a standalone delta CRL cannot be selected as a base CRL.
 * 4.Enable CRL lite mode when runtime flag switching is required.
 * 5.Call HITLS_X509_VerifyCrl again in CRL lite mode.
 * @expect
 * 1.Full mode returns HITLS_X509_ERR_VFY_CRL_NOT_FOUND for the standalone delta CRL fixture.
 * 2.CRL lite mode returns HITLS_X509_ERR_PROCESS_CRITICALEXT for critical DeltaCRLIndicator.
 * @prior nan
 * @auto FALSE
 @ */
/* BEGIN_CASE */
void SDV_X509_STORE_VFY_CRL_LITE_CRL_DELTA_CRITICAL_FUNC_TC001(char *certPath, char *crlPath)
{
    int32_t ret;
    TestMemInit();
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(storeCtx, NULL);
    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ret = HITLS_AddBundlePemToChain(&chain, BUNDLE_TYPE_CERT, certPath);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_LoadBundlePemToStoreCrl(storeCtx, crlPath);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    int64_t timeval = 1789430400; /* 2026-09-15 00:00:00 UTC */
    storeCtx->certChain = chain;

#ifndef HITLS_PKI_X509_VFY_CRL_LITE
    /* A standalone delta CRL is ignored by full CRL verification because no base CRL can be selected. */
    ret = HITLS_X509_VerifyCrl(storeCtx, chain, &timeval);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_CRL_NOT_FOUND);
    storeCtx->verifyParam.flags |= HITLS_X509_VFY_FLAG_CRL_LITE;
#endif

    ret = HITLS_X509_VerifyCrl(storeCtx, chain, &timeval);
    ASSERT_EQ(ret, HITLS_X509_ERR_PROCESS_CRITICALEXT);
EXIT:
    HITLS_X509_FreeStoreCtxMock(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_CTRL_FUNC_TC001(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    int32_t val = 20;
    int32_t ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_DEPTH, &val, sizeof(int32_t));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(store->verifyParam.maxDepth, val);
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &val, sizeof(uint32_t));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(store->verifyParam.securityBits, val);
    ASSERT_EQ(store->verifyParam.flags, HITLS_X509_VFY_FLAG_SECBITS);
    int64_t timeval = 55;
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &timeval, sizeof(timeval));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(store->verifyParam.time, timeval);
    ASSERT_EQ(store->verifyParam.flags & HITLS_X509_VFY_FLAG_TIME, HITLS_X509_VFY_FLAG_TIME);
    timeval = HITLS_X509_VFY_FLAG_TIME;
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &timeval, sizeof(timeval));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(store->verifyParam.flags & HITLS_X509_VFY_FLAG_TIME, 0);
    ASSERT_EQ(store->verifyParam.flags, HITLS_X509_VFY_FLAG_SECBITS);
    int ref;
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_REF_UP, &ref, sizeof(int));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(ref, 2);
    HITLS_X509_StoreCtxFree(store);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_CTRL_PARAM_FLAG_TC001(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    uint64_t flag64 = HITLS_X509_VFY_FLAG_TIME;
    uint64_t flag = 0;

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag64, sizeof(flag64)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_PARAM_FLAGS, &flag, sizeof(flag)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(flag, flag64);
    HITLS_X509_StoreCtxFree(store);
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    uint32_t flag32 = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;
    flag = 0;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag32, sizeof(flag32)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_PARAM_FLAGS, &flag, sizeof(flag)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(flag, flag32);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
}
/* END_CASE */

/**
 * @test   SDV_X509_STORE_CTRL_LONG_IPV6_HOST_TC001
 * @title  StoreCtx host setting accepts long IPv4-embedded IPv6 literals.
 * @brief  1. Create a X509 store context.
 *         2. Set a 45-character IPv4-embedded IPv6 literal as the verification host.
 *         3. Verify that the value is parsed and stored as an IP address, not as a DNS hostname.
 * @expect 1. Host setting succeeds.
 *         2. The parsed IP bytes match the expected 16-byte IPv6 address.
 *         3. No DNS hostname entry is added to the verification parameters.
 */
/* BEGIN_CASE */
void SDV_X509_STORE_CTRL_LONG_IPV6_HOST_TC001(void)
{
#if defined(HITLS_PKI_X509_VFY_IDENTITY)
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    const char *host = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";
    const unsigned char expectIp[16] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    };

    ASSERT_TRUE(store != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_HOST, (void *)host, 0), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(store->verifyParam.ip != NULL);
    ASSERT_EQ(store->verifyParam.ipLen, (int32_t)sizeof(expectIp));
    ASSERT_TRUE(memcmp(store->verifyParam.ip, expectIp, sizeof(expectIp)) == 0);
    ASSERT_TRUE(store->verifyParam.hostnames == NULL || BSL_LIST_COUNT(store->verifyParam.hostnames) == 0);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_StoreCtxFree(store);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_CTRL_CERT_FUNC_TC002(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_Cert *cert = NULL;
    int32_t ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/asn1/rsa2048ssa-pss.crt", &cert);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, cert, sizeof(HITLS_X509_Cert));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(cert->references.count, 2);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 1);
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, cert, sizeof(HITLS_X509_Cert));
    ASSERT_EQ(ret, HITLS_X509_ERR_CERT_EXIST);
    HITLS_X509_Crl *crl = NULL;
    ret = HITLS_X509_CrlParseFile(BSL_FORMAT_ASN1, "../testdata/cert/asn1/ca-empty-rsa-sha256-v2.der", &crl);
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crl, sizeof(HITLS_X509_Crl));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(crl->references.count, 2);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->crls), 1);
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crl, sizeof(HITLS_X509_Crl));
    ASSERT_TRUE(ret != HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackNotEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CrlFree(crl);
}
/* END_CASE */

#ifdef HITLS_PKI_X509_VFY_CB
static int32_t X509StoreCtrlCbkSuc(int32_t err, HITLS_X509_StoreCtx *ctx)
{
    (void)ctx;
    (void)err;
    return HITLS_PKI_SUCCESS;
}
#endif

/* BEGIN_CASE */
void SDV_X509_STORE_CTRL_NEW_FIELDS_FUNC_TC003(void)
{
#ifdef HITLS_PKI_X509_VFY_CB
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    /* Test error field */
    int32_t errorVal = 12345;
    int32_t ret;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_ERROR, &errorVal, sizeof(int32_t)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(store->error, errorVal);

    int32_t getErrorVal = 0;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_ERROR, &getErrorVal, sizeof(int32_t)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(getErrorVal, errorVal);

    /* Test current field */
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/asn1/rsa2048ssa-pss.crt", &cert),
              HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *getCurrentCert = NULL;
    ASSERT_EQ(
        HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_CUR_CERT, &getCurrentCert, sizeof(HITLS_X509_Cert *)),
        HITLS_PKI_SUCCESS);

    /* Test verify callback field */
    int32_t (*testCallback)(int32_t, HITLS_X509_StoreCtx*) = X509StoreCtrlCbkSuc;
    int32_t (*getCallback)(int32_t, HITLS_X509_StoreCtx*) = NULL;

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB, testCallback, sizeof(testCallback)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(store->verifyCb, testCallback);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_VERIFY_CB, &getCallback, sizeof(getCallback)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(getCallback, testCallback);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_USR_DATA, &ret, sizeof(void *)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(store->usrData, &ret);
    void *tmp = NULL;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_USR_DATA, &tmp, sizeof(void *)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(tmp, &ret);

    /* Test current depth field */
    int32_t depthVal = 5;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CUR_DEPTH, &depthVal, sizeof(int32_t)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(store->curDepth, depthVal);

    int32_t getDepthVal = 0;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_CUR_DEPTH, &getDepthVal, sizeof(int32_t)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(getDepthVal, depthVal);
    ASSERT_TRUE(TestIsErrStackEmpty());

    /* Test invalid parameters */
    ASSERT_NE(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_ERROR, &errorVal, sizeof(int32_t) - 1),
              HITLS_PKI_SUCCESS);
    ASSERT_NE(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_ERROR, &getErrorVal, sizeof(int32_t) - 1),
              HITLS_PKI_SUCCESS);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(cert);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_CTRL_NEW_FIELDS_INVALID_FUNC_TC004(void)
{
#ifdef HITLS_PKI_X509_VFY_CB
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    /* Test with NULL parameters */
    ASSERT_NE(HITLS_X509_StoreCtxCtrl(NULL, HITLS_X509_STORECTX_SET_ERROR, NULL, 0), HITLS_PKI_SUCCESS);
    ASSERT_NE(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_ERROR, NULL, sizeof(int32_t)), HITLS_PKI_SUCCESS);

    ASSERT_NE(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_USR_DATA, NULL, 0), HITLS_PKI_SUCCESS);
    ASSERT_NE(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_USR_DATA, NULL, sizeof(int32_t)),
              HITLS_PKI_SUCCESS);

    /* Test with invalid command */
    int32_t val = 0;
    ASSERT_NE(HITLS_X509_StoreCtxCtrl(store, 999, &val, sizeof(int32_t)), HITLS_PKI_SUCCESS);

EXIT:
    HITLS_X509_StoreCtxFree(store);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

static int32_t HITLS_AddCertToStoreTest(char *path, HITLS_X509_StoreCtx *store, HITLS_X509_Cert **cert)
{
    int32_t ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, path, cert);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, *cert, sizeof(HITLS_X509_Cert));
}

static int32_t HITLS_AddCrlToStoreTest(char *path, HITLS_X509_StoreCtx *store, HITLS_X509_Crl **crl)
{
    int32_t ret = HITLS_X509_CrlParseFile(BSL_FORMAT_UNKNOWN, path, crl);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, *crl, sizeof(HITLS_X509_Crl));
}

static BslUnixTime STUB_BSL_SAL_CurrentSysTimeGet_Zero(void)
{
    return 0;
}

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_FUNC_TC001(char *rootPath, char *caPath, char *cert, char *crlPath, int vfyFlag)
{
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_Cert *entity = NULL;
    HITLS_X509_Crl *crl = NULL;
    HITLS_X509_List *chain = NULL;
    int64_t timeval = time(NULL);
    int64_t flag = HITLS_X509_VFY_FLAG_CRL_ALL;
    bool withIntCa = strlen(caPath) > 0;

    TestMemInit();

    store = HITLS_X509_StoreCtxNew();
    store->verifyParam.flags |= vfyFlag;
    ASSERT_TRUE(store != NULL);

    ASSERT_EQ(HITLS_AddCertToStoreTest(rootPath, store, &root), HITLS_PKI_SUCCESS);
    if (withIntCa) {
        ASSERT_EQ(HITLS_AddCertToStoreTest(caPath, store, &ca), HITLS_PKI_SUCCESS);
    }

    ASSERT_TRUE(HITLS_AddCertToStoreTest(cert, store, &entity) != HITLS_PKI_SUCCESS);
    TestErrClear();
    ASSERT_EQ(HITLS_AddCrlToStoreTest(crlPath, store, &crl), HITLS_PKI_SUCCESS);

    ASSERT_EQ(BSL_LIST_COUNT(store->store->crls), 1);
    if (withIntCa) {
        ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 2);
    } else {
        ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 1);
    }
    ASSERT_TRUE(HITLS_X509_CertChainBuild(store, false, entity, &chain) == HITLS_PKI_SUCCESS);
    if (withIntCa) {
        ASSERT_EQ(BSL_LIST_COUNT(chain), 2);
    } else {
        ASSERT_EQ(BSL_LIST_COUNT(chain), 1);
    }
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &timeval, sizeof(timeval)), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flag, sizeof(flag)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    HITLS_X509_CrlFree(crl);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_FUNC_TC002(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_Cert *ca = NULL;
    int32_t ret = HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/inter.der", store, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *entity = NULL;
    ret = HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/end.der", store, &entity);
    ASSERT_TRUE(ret != HITLS_PKI_SUCCESS);
    TestErrClear();
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 1);
    HITLS_X509_List *chain = NULL;
    ret = HITLS_X509_CertChainBuild(store, false, entity, &chain);
    ASSERT_TRUE(ret == HITLS_PKI_SUCCESS);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_Cert *root = NULL;
    ret = HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/ca.der", store, &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_X509_CertChainBuild(store, false, entity, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 2);
    int64_t timeval = time(NULL);
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &timeval, sizeof(timeval));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

static int32_t X509_AddCertToChainTest(HITLS_X509_List *chain, HITLS_X509_Cert *cert)
{
    int ref;
    int32_t ret = HITLS_X509_CertCtrl(cert, HITLS_X509_REF_UP, &ref, sizeof(int));
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = BSL_LIST_AddElement(chain, cert, BSL_LIST_POS_END);
    if (ret != HITLS_PKI_SUCCESS) {
        HITLS_X509_CertFree(cert);
    }
    return ret;
}

typedef struct {
    HITLS_X509_StoreCtx *srcStore;
    const char *entityPath;
    const char *expectPeername;
    uint32_t expectChainCount;
    uint32_t loops;
    int32_t result;
} X509StoreDupVerifyThreadArg;

typedef struct {
    HITLS_X509_StoreCtx *srcStore;
    uint32_t expectHostCount;
    uint32_t expectUriCount;
    uint32_t expectSrvCount;
    /* hostflags is part of the duplicated identity configuration and should stay unchanged after dup. */
    uint32_t expectHostFlags;
    int32_t expectIpLen;
    /* Some duplication tests configure URI/SRV-ID only, so the helper must match IP presence explicitly. */
    bool expectIpConfigured;
    /* clone thread only duplicates the ctx, so peername should match the pre-verify expectation. */
    const char *expectPeername;
    uint32_t loops;
    int32_t result;
} X509StoreDupCloneThreadArg;

typedef struct {
    HITLS_X509_StoreCtx *srcStore;
    HITLS_X509_Cert *entity;
    uint32_t expectChainCount;
    uint32_t loops;
    int32_t result;
} X509StoreDupVerifySharedThreadArg;

#if defined(HITLS_PKI_X509_CRL_PARSE)
typedef struct {
    HITLS_X509_StoreCtx *srcStore;
    HITLS_X509_List *chain;
    uint32_t loops;
    int32_t result;
} X509VerifyCrlThreadArg;
#endif

static uint32_t X509_TestListCount(const BslList *list)
{
    return (list == NULL) ? 0 : BSL_LIST_COUNT(list);
}

static uint32_t X509_CountLayer2NameNodes(const BSL_ASN1_List *list)
{
    uint32_t count = 0;

    if (list == NULL) {
        return 0;
    }
    for (BslListNode *nodeIt = BSL_LIST_FirstNode((BslList *)(uintptr_t)list); nodeIt != NULL;
        nodeIt = BSL_LIST_GetNextNode((BslList *)(uintptr_t)list, nodeIt)) {
        HITLS_X509_NameNode *nameNode = (HITLS_X509_NameNode *)BSL_LIST_GetData(nodeIt);
        if (nameNode != NULL && nameNode->layer == 2) {
            count++;
        }
    }
    return count;
}

static uint32_t X509_CountCachedUtf8NameNodes(const BSL_ASN1_List *list)
{
    uint32_t count = 0;

    if (list == NULL) {
        return 0;
    }
    for (BslListNode *nodeIt = BSL_LIST_FirstNode((BslList *)(uintptr_t)list); nodeIt != NULL;
        nodeIt = BSL_LIST_GetNextNode((BslList *)(uintptr_t)list, nodeIt)) {
        HITLS_X509_NameNode *nameNode = (HITLS_X509_NameNode *)BSL_LIST_GetData(nodeIt);
        if (nameNode != NULL && nameNode->layer == 2 &&
            nameNode->utf8Value.tag == BSL_ASN1_TAG_UTF8STRING && nameNode->utf8Value.buff != NULL) {
            count++;
        }
    }
    return count;
}

static bool X509_NameListHasValueTag(const BSL_ASN1_List *list, uint8_t tag)
{
    if (list == NULL) {
        return false;
    }
    for (BslListNode *nodeIt = BSL_LIST_FirstNode((BslList *)(uintptr_t)list); nodeIt != NULL;
        nodeIt = BSL_LIST_GetNextNode((BslList *)(uintptr_t)list, nodeIt)) {
        HITLS_X509_NameNode *nameNode = (HITLS_X509_NameNode *)BSL_LIST_GetData(nodeIt);
        if (nameNode != NULL && nameNode->layer == 2 && nameNode->nameValue.tag == tag) {
            return true;
        }
    }
    return false;
}

static int32_t X509_ConfigStoreDupIdentity(HITLS_X509_StoreCtx *storeCtx)
{
#if defined(HITLS_PKI_X509_VFY_IDENTITY)
    uint32_t hostFlags = HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD;

    int32_t ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_HOST_FLAG, &hostFlags, sizeof(hostFlags));
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_HOST, (void *)"www.example.com", 0);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_HOST, (void *)"::ffff:192.0.2.128", 0);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
#else
    (void)storeCtx;
#endif
    return HITLS_PKI_SUCCESS;
}

static int32_t X509_ConfigStoreUriSrvIdentity(HITLS_X509_StoreCtx *storeCtx)
{
#if defined(HITLS_PKI_X509_VFY_IDENTITY)
    int32_t ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_URI_ID,
        (void *)"https://no-match.example.edu", 0);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_URI_ID,
        (void *)"https://example.com", 0);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_SRV_ID,
        (void *)"_xmpp.example.net", 0);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_SRV_ID,
        (void *)"_imaps.example.net", 0);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
#else
    (void)storeCtx;
#endif
    return HITLS_PKI_SUCCESS;
}

static int32_t X509_RunStoreDupVerify(HITLS_X509_StoreCtx *storeCtx, const char *entityPath,
    const char *expectPeername, uint32_t *chainCount)
{
    int32_t ret;
    char *peername = NULL;
    HITLS_X509_Cert *entity = NULL;
    HITLS_X509_List *chain = NULL;

    ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, entityPath, &entity);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = HITLS_X509_CertChainBuild(storeCtx, false, entity, &chain);
    if (ret != HITLS_PKI_SUCCESS) {
        HITLS_X509_CertFree(entity);
        return ret;
    }
    if (chainCount != NULL) {
        *chainCount = X509_TestListCount(chain);
    }

    ret = HITLS_X509_CertVerify(storeCtx, chain);
    if (ret != HITLS_PKI_SUCCESS) {
        goto EXIT;
    }

#if defined(HITLS_PKI_X509_VFY_IDENTITY)
    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_GET_PEERNAME, &peername, sizeof(char *));
    if (ret != HITLS_PKI_SUCCESS) {
        goto EXIT;
    }
    if ((expectPeername == NULL && peername != NULL) ||
        (expectPeername != NULL && (peername == NULL || strcmp(peername, expectPeername) != 0))) {
        ret = BSL_INTERNAL_EXCEPTION;
    }
#else
    (void)expectPeername;
#endif

EXIT:
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CertFree(entity);
    return ret;
}

static int32_t X509_RunStoreDupVerifyWithEntity(HITLS_X509_StoreCtx *storeCtx, HITLS_X509_Cert *entity,
    uint32_t *chainCount)
{
    int32_t ret;
    HITLS_X509_List *chain = NULL;

    ret = HITLS_X509_CertChainBuild(storeCtx, false, entity, &chain);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    if (chainCount != NULL) {
        *chainCount = X509_TestListCount(chain);
    }

    ret = HITLS_X509_CertVerify(storeCtx, chain);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    return ret;
}

static void X509StoreDupCloneThread(void *arg)
{
    X509StoreDupCloneThreadArg *threadArg = (X509StoreDupCloneThreadArg *)arg;
    threadArg->result = BSL_INTERNAL_EXCEPTION;

    for (uint32_t i = 0; i < threadArg->loops; i++) {
        char *peername = NULL;
        HITLS_X509_StoreCtx *dupStore = HITLS_X509_StoreCtxDup(threadArg->srcStore);
        if (dupStore == NULL) {
            threadArg->result = BSL_MALLOC_FAIL;
            return;
        }
#if defined(HITLS_PKI_X509_VFY_IDENTITY)
        /* hostnames/ip/hostflags are configuration state copied by StoreCtxDup. */
        if (X509_TestListCount(dupStore->verifyParam.hostnames) != threadArg->expectHostCount ||
            X509_TestListCount(dupStore->verifyParam.uriIds) != threadArg->expectUriCount ||
            X509_TestListCount(dupStore->verifyParam.srvIds) != threadArg->expectSrvCount ||
            dupStore->verifyParam.ipLen != threadArg->expectIpLen ||
            dupStore->verifyParam.hostflags != threadArg->expectHostFlags ||
            ((dupStore->verifyParam.ip != NULL) != threadArg->expectIpConfigured)) {
            HITLS_X509_StoreCtxFree(dupStore);
            return;
        }
        /* peername is result/session state: clone-only path should keep it at the expected pre-verify value. */
        if (HITLS_X509_StoreCtxCtrl(dupStore, HITLS_X509_STORECTX_GET_PEERNAME, &peername,
            sizeof(char *)) != HITLS_PKI_SUCCESS ||
            ((threadArg->expectPeername == NULL && peername != NULL) ||
            (threadArg->expectPeername != NULL && (peername == NULL ||
            strcmp(peername, threadArg->expectPeername) != 0)))) {
            HITLS_X509_StoreCtxFree(dupStore);
            return;
        }
#endif
        HITLS_X509_StoreCtxFree(dupStore);
    }
    threadArg->result = HITLS_PKI_SUCCESS;
}

static void X509StoreDupVerifyThread(void *arg)
{
    X509StoreDupVerifyThreadArg *threadArg = (X509StoreDupVerifyThreadArg *)arg;
    threadArg->result = BSL_INTERNAL_EXCEPTION;

    for (uint32_t i = 0; i < threadArg->loops; i++) {
        uint32_t chainCount = 0;
        HITLS_X509_StoreCtx *dupStore = HITLS_X509_StoreCtxDup(threadArg->srcStore);
        if (dupStore == NULL) {
            threadArg->result = BSL_MALLOC_FAIL;
            return;
        }
        int32_t ret = X509_RunStoreDupVerify(dupStore, threadArg->entityPath, threadArg->expectPeername, &chainCount);
        HITLS_X509_StoreCtxFree(dupStore);
        if (ret != HITLS_PKI_SUCCESS || chainCount != threadArg->expectChainCount) {
            threadArg->result = (ret == HITLS_PKI_SUCCESS) ? BSL_INTERNAL_EXCEPTION : ret;
            return;
        }
    }
    threadArg->result = HITLS_PKI_SUCCESS;
}

static void X509StoreDupVerifySharedThread(void *arg)
{
    X509StoreDupVerifySharedThreadArg *threadArg = (X509StoreDupVerifySharedThreadArg *)arg;
    threadArg->result = BSL_INTERNAL_EXCEPTION;

    for (uint32_t i = 0; i < threadArg->loops; i++) {
        uint32_t chainCount = 0;
        HITLS_X509_StoreCtx *dupStore = HITLS_X509_StoreCtxDup(threadArg->srcStore);
        if (dupStore == NULL) {
            threadArg->result = BSL_MALLOC_FAIL;
            return;
        }
        int32_t ret = X509_RunStoreDupVerifyWithEntity(dupStore, threadArg->entity, &chainCount);
        HITLS_X509_StoreCtxFree(dupStore);
        if (ret != HITLS_PKI_SUCCESS || chainCount != threadArg->expectChainCount) {
            threadArg->result = (ret == HITLS_PKI_SUCCESS) ? BSL_INTERNAL_EXCEPTION : ret;
            return;
        }
    }
    threadArg->result = HITLS_PKI_SUCCESS;
}

#if defined(HITLS_PKI_X509_CRL_PARSE)
static HITLS_X509_List *X509_DupCertChain(const HITLS_X509_List *src)
{
    HITLS_X509_List *dst = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    if (dst == NULL) {
        return NULL;
    }
    for (BslListNode *node = BSL_LIST_FirstNode(src); node != NULL; node = BSL_LIST_GetNextNode(src, node)) {
        if (X509_AddCertToChainTest(dst, BSL_LIST_GetData(node)) != HITLS_PKI_SUCCESS) {
            BSL_LIST_FREE(dst, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
            return NULL;
        }
    }
    return dst;
}

static void X509VerifyCrlThread(void *arg)
{
    X509VerifyCrlThreadArg *threadArg = (X509VerifyCrlThreadArg *)arg;
    threadArg->result = BSL_INTERNAL_EXCEPTION;

    for (uint32_t i = 0; i < threadArg->loops; i++) {
        HITLS_X509_StoreCtx *dupStore = HITLS_X509_StoreCtxDup(threadArg->srcStore);
        HITLS_X509_List *dupChain = X509_DupCertChain(threadArg->chain);
        if (dupStore == NULL || dupChain == NULL) {
            HITLS_X509_StoreCtxFree(dupStore);
            BSL_LIST_FREE(dupChain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
            threadArg->result = BSL_MALLOC_FAIL;
            return;
        }
        dupStore->certChain = dupChain;
        int32_t ret = HITLS_X509_VerifyCrl(dupStore, dupChain, NULL);
        HITLS_X509_StoreCtxFree(dupStore);
        if (ret != HITLS_PKI_SUCCESS) {
            threadArg->result = ret;
            return;
        }
    }
    threadArg->result = HITLS_PKI_SUCCESS;
}
#endif

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_FUNC_TC003(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_Cert *root = NULL;
    int32_t ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-pss-v3/ca.der", &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/inter.der", store, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *entity = NULL;
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-pss-v3/end.der", &entity);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 1);
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(chain != NULL);
    ret = X509_AddCertToChainTest(chain, entity);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = X509_AddCertToChainTest(chain, ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_TRUE(ret != HITLS_PKI_SUCCESS);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_FUNC_TC004(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_Cert *root = NULL;
    int32_t ret = HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/ca.der", store, &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 1);
    HITLS_X509_List *chain = NULL;
    ret = HITLS_X509_CertChainBuild(store, false, root, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(chain != NULL);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 1);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_FUNC_TC005(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_Cert *root = NULL;
    int32_t ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-pss-v3/ca.der", &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 0);
    HITLS_X509_List *chain = NULL;
    ret = HITLS_X509_CertChainBuild(store, false, root, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(chain != NULL);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 1);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_TRUE(ret != HITLS_PKI_SUCCESS);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_FUNC_TC006(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_Cert *root = NULL;
    int32_t ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-pss-v3/ca.der", &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 0);
    HITLS_X509_List *chain = NULL;
    ret = HITLS_X509_CertChainBuild(store, false, root, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(chain != NULL);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 1);
    int64_t timeval = 5555;
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &timeval, sizeof(timeval));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_TRUE(ret != HITLS_PKI_SUCCESS);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_FUNC_TC007(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_Cert *root = NULL;
    int32_t ret = HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-v3/rootca.der", store, &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *ca = NULL;
    ret = HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-v3/ca.der", store, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *entity = NULL;
    ret = HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-v3/cert.der", store, &entity);
    ASSERT_TRUE(ret != HITLS_PKI_SUCCESS);
    TestErrClear();
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 2);
    int32_t depth = 2;
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_DEPTH, &depth, sizeof(depth));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    HITLS_X509_List *chain = NULL;
    ret = HITLS_X509_CertChainBuild(store, false, entity, &chain);
    ASSERT_TRUE(ret == HITLS_PKI_SUCCESS);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(chain != NULL);
    ret = X509_AddCertToChainTest(chain, entity);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    int64_t timeval = time(NULL);
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &timeval, sizeof(timeval));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_TRUE(ret != HITLS_PKI_SUCCESS);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

#ifdef HITLS_PKI_X509_VFY_CB
#define HITLS_X509_CBK_ERR (-1)

static int32_t X509_STORECTX_VerifyCb1(int32_t err, HITLS_X509_StoreCtx *ctx)
{
    (void)ctx;
    switch (err) {
        case HITLS_X509_ERR_VFY_SKI_NOT_FOUND:
        case HITLS_X509_ERR_VFY_GET_NOTBEFORE_FAIL:
        case HITLS_X509_ERR_VFY_NOTBEFORE_IN_FUTURE:
        case HITLS_X509_ERR_VFY_GET_NOTAFTER_FAIL:
        case HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED:
        case HITLS_X509_ERR_VFY_GET_THISUPDATE_FAIL:
        case HITLS_X509_ERR_VFY_THISUPDATE_IN_FUTURE:
        case HITLS_X509_ERR_VFY_GET_NEXTUPDATE_FAIL:
        case HITLS_X509_ERR_VFY_NEXTUPDATE_EXPIRED:
        case HITLS_X509_ERR_VFY_CRLSIGN_FAIL:
        case HITLS_X509_ERR_VFY_CERT_SIGN_FAIL:
        case HITLS_X509_ERR_VFY_GET_PUBKEY_SIGNID:
        case HITLS_X509_ERR_VFY_CRL_NOT_FOUND:
        case HITLS_X509_ERR_VFY_CERT_REVOKED:
        default:
            return 0;
    }
}

static int32_t X509_STORECTX_VerifyCb2(int32_t err, HITLS_X509_StoreCtx *ctx)
{
    (void)ctx;
    if (err != 0) {
        return err;
    }
    return HITLS_X509_CBK_ERR;
}

static int32_t X509_STORECTX_VerifyCb3(int32_t err, HITLS_X509_StoreCtx *ctx)
{
    (void)ctx;
    if (err == HITLS_X509_ERR_CHAIN_DEPTH_UP_LIMIT) {
        return 0;
    }
    return err;
}

static int32_t X509StoreCtrlCbk(HITLS_X509_StoreCtx *store, int cbkflag)
{
    if (cbkflag == 0) {
        return HITLS_PKI_SUCCESS;
    }
    X509_STORECTX_VerifyCb cbk = NULL;
    if (cbkflag == 1) {
        cbk = X509_STORECTX_VerifyCb1;
    } else {
        cbk = X509_STORECTX_VerifyCb2;
    }

    return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB, cbk, sizeof(X509_STORECTX_VerifyCb));
}
#endif

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_FUNC_TC008(char *rootPath, char *caPath, char *cert, char *rootcrlpath, char *cacrlpath,
                                          int flag, int cbk, int except)
{
    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_Cert *root = NULL;
    int32_t ret = HITLS_AddCertToStoreTest(rootPath, store, &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *ca = NULL;
    ret = HITLS_AddCertToStoreTest(caPath, store, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *entity = NULL;
    ret = HITLS_AddCertToStoreTest(cert, store, &entity);
    ASSERT_TRUE(ret != HITLS_PKI_SUCCESS);
    TestErrClear();
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 2);
    HITLS_X509_Crl *rootcrl = NULL;
    if (strlen(rootcrlpath) != 0) {
        ret = HITLS_AddCrlToStoreTest(rootcrlpath, store, &rootcrl);
        ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    }
    HITLS_X509_Crl *cacrl = NULL;
    ret = HITLS_AddCrlToStoreTest(cacrlpath, store, &cacrl);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    if (strlen(rootcrlpath) == 0) {
        ASSERT_EQ(BSL_LIST_COUNT(store->store->crls), 1);
    } else {
        ASSERT_EQ(BSL_LIST_COUNT(store->store->crls), 2);
    }
#ifndef HITLS_PKI_X509_VFY_CB
    if (cbk != 0) {
        goto EXIT;
    }
#else
    ASSERT_EQ(X509StoreCtrlCbk(store, cbk), HITLS_PKI_SUCCESS);
#endif

    int32_t depth = 3;
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_DEPTH, &depth, sizeof(depth));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    HITLS_X509_List *chain = NULL;
    ret = HITLS_X509_CertChainBuild(store, false, entity, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    int64_t setFlag = (int64_t)flag;
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &setFlag, sizeof(int64_t));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    int64_t timeval = time(NULL);
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &timeval, sizeof(timeval));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_TRUE(ret == except);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    HITLS_X509_CrlFree(rootcrl);
    HITLS_X509_CrlFree(cacrl);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_FUNC_TC009(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_TRUE(ret != HITLS_PKI_SUCCESS);
    TestErrClear();
    HITLS_X509_Cert *root = NULL;
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-pss-v3/ca.der", &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = X509_AddCertToChainTest(chain, root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = BSL_LIST_AddElementInt(chain, NULL, BSL_LIST_POS_BEGIN);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_TRUE(ret != HITLS_PKI_SUCCESS);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @test SDV_X509_BUILD_CERT_CHAIN_FUNC_TC010
 * @spec -
 * @title Build a certificate chain without the root certificate.
 * @precon The trust store contains the intermediate CA and root CA certificates.
 * @brief
 * 1.Load the intermediate CA and root CA certificates into the trust store.
 * 2.Build the entity certificate chain with isWithRoot set to false.
 * 3.Check that the returned chain contains only the entity and intermediate CA certificates.
 * @expect
 * 1.The chain is built successfully and excludes the root certificate.
 * @prior nan
 * @auto TRUE
 */
/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_FUNC_TC010(void)
{
    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_Cert *entity = NULL;
    HITLS_X509_List *chain = NULL;

    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-v3/rootca.der", store, &root),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-v3/ca.der", store, &ca), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(
        BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-v3/cert.der", &entity), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 2);
    ASSERT_EQ(HITLS_X509_CertCmp((HITLS_X509_Cert *)BSL_LIST_FirstNodeData(chain), entity), 0);
    ASSERT_EQ(HITLS_X509_CertCmp(
        (HITLS_X509_Cert *)BSL_LIST_GetData(BSL_LIST_LastNode(chain)), ca), 0);
    ASSERT_NE(HITLS_X509_CertCmp(
        (HITLS_X509_Cert *)BSL_LIST_GetData(BSL_LIST_LastNode(chain)), root), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @test SDV_X509_BUILD_CERT_CHAIN_FUNC_TC011
 * @title Build a chain for a single self-signed entity certificate.
 * @precon nan
 * @brief Parse a self-signed entity certificate, optionally add the same certificate to the trust store, and build
 *        the chain with or without the root certificate.
 * @expect The return value and resulting chain reflect whether the self-signed entity is present in the trust store.
 */
/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_FUNC_TC011(char *certPath, int addToStore, int withRoot, int expectedRet,
    int expectedCount)
{
    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_Cert *entity = NULL;
    HITLS_X509_List *chain = NULL;
    ASSERT_TRUE(store != NULL);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certPath, &entity), HITLS_PKI_SUCCESS);

    if (addToStore != 0) {
        ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
            entity, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);
        ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 1);
    }

    ASSERT_EQ(HITLS_X509_CertChainBuild(store, withRoot != 0, entity, &chain), expectedRet);
    if (expectedRet == HITLS_PKI_SUCCESS) {
        ASSERT_TRUE(chain != NULL);
        ASSERT_EQ(BSL_LIST_COUNT(chain), expectedCount);
        ASSERT_EQ(HITLS_X509_CertCmp((HITLS_X509_Cert *)BSL_LIST_FirstNodeData(chain), entity), 0);
        ASSERT_TRUE(TestIsErrStackEmpty());
    } else {
        ASSERT_TRUE(chain == NULL);
        TestErrClear();
    }

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_WITH_ROOT_FUNC_TC001(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_Cert *entity = NULL;
    int32_t ret = HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-v3/cert.der", store, &entity);
    ASSERT_TRUE(ret != HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 0);
    HITLS_X509_Cert *ca = NULL;
    ret = HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-v3/ca.der", store, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 1);
    HITLS_X509_List *chain = NULL;
    ret = HITLS_X509_CertChainBuild(store, true, entity, &chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND);
    HITLS_X509_Cert *root = NULL;
    ret = HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-v3/rootca.der", store, &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 2);
    ret = HITLS_X509_CertChainBuild(store, true, entity, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 3);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_SM2_CERT_USERID_FUNC_TC001(char *caCertPath, char *interCertPath, char *entityCertPath,
                                         int isUseDefaultUserId)
{
    TestMemInit();
    TestRandInit();
    HITLS_X509_Cert *entityCert = NULL;
    HITLS_X509_Cert *interCert = NULL;
    HITLS_X509_Cert *caCert = NULL;
    HITLS_X509_List *chain = NULL;
    char sm2DefaultUserid[] = "1234567812345678";
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);
    ASSERT_EQ(HITLS_AddCertToStoreTest(caCertPath, storeCtx, &caCert), 0);
    ASSERT_EQ(HITLS_AddCertToStoreTest(interCertPath, storeCtx, &interCert), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, entityCertPath, &entityCert), 0);
    ASSERT_EQ(BSL_LIST_COUNT(storeCtx->store->certs), 2);
    if (isUseDefaultUserId != 0) {
        ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_VFY_SM2_USERID, sm2DefaultUserid,
                                          strlen(sm2DefaultUserid)),
                  0);
    }
    ASSERT_EQ(HITLS_X509_CertChainBuild(storeCtx, false, entityCert, &chain), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_StoreCtxFree(storeCtx);
    HITLS_X509_CertFree(entityCert);
    HITLS_X509_CertFree(interCert);
    HITLS_X509_CertFree(caCert);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_LOAD_CA_PATH_FUNC_TC001(void)
{
    TestMemInit();
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);

    // Test adding additional CA path
    const char *testPath1 = "/usr/local/ssl/certs";
    int32_t ret =
        HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)testPath1, strlen(testPath1));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = HITLS_X509_StoreCtxCtrl(NULL, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)testPath1, strlen(testPath1));
    ASSERT_EQ(ret, HITLS_X509_ERR_INVALID_PARAM);

    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH, NULL, strlen(testPath1));
    ASSERT_EQ(ret, HITLS_X509_ERR_INVALID_PARAM);

    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)testPath1, 0);
    ASSERT_EQ(ret, HITLS_X509_ERR_INVALID_PARAM);

    ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)testPath1, 4097);
    ASSERT_EQ(ret, HITLS_X509_ERR_INVALID_PARAM);

EXIT:
    HITLS_X509_StoreCtxFree(storeCtx);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_LOAD_CA_PATH_CHAIN_BUILD_TC001(void)
{
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);

    // Add additional CA paths
    const char *caPath = "../testdata/tls/certificate/pem/rsa_sha256";
    int32_t ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)caPath, strlen(caPath));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    // Load the certificate to be verified
    const char *certToVerify = "../testdata/tls/certificate/pem/rsa_sha256/client.pem";
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certToVerify, &cert);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    // Build certificate chain with on-demand CA loading from multiple paths
    ret = HITLS_X509_CertChainBuild(storeCtx, true, cert, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_NE(chain, NULL);

    uint32_t chainLength = BSL_LIST_COUNT(chain);
    ASSERT_TRUE(chainLength >= 1);

    // Verify the certificate chain
    ret = HITLS_X509_CertVerify(storeCtx, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_StoreCtxFree(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_LOAD_CA_PATH_CHAIN_BUILD_TC002(void)
{
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);

    // Add additional CA paths
    const char *caPath = "../testdata/tls/certificate/pem/ed25519";
    int32_t ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)caPath, strlen(caPath));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    // Load the certificate to be verified
    const char *certToVerify = "../testdata/tls/certificate/pem/rsa_sha256/client.pem";
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certToVerify, &cert);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    // Build certificate chain with on-demand CA loading from multiple paths
    ret = HITLS_X509_CertChainBuild(storeCtx, true, cert, &chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY);
    ASSERT_EQ(chain, NULL);
EXIT:
    HITLS_X509_CertFree(cert);
    HITLS_X509_StoreCtxFree(storeCtx);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_LOAD_CA_PATH_CHAIN_BUILD_TC003(void)
{
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);

    // Add additional CA paths
    const char *caPath = "../testdata/tls/certificate/pem/test_dir";
    int32_t ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)caPath, strlen(caPath));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    // Load the certificate to be verified
    const char *certToVerify = "../testdata/tls/certificate/pem/rsa_sha256/client.pem";
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certToVerify, &cert);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    // Build certificate chain with on-demand CA loading from multiple paths
    ret = HITLS_X509_CertChainBuild(storeCtx, true, cert, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_NE(chain, NULL);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_StoreCtxFree(storeCtx);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_LOAD_CA_PATH_CHAIN_BUILD_TC004(void)
{
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);

    // Add additional CA paths
    const char *caPath = "../testdata/tls/certificate/pem/test_dir";
    int32_t ret = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)caPath, strlen(caPath));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    // Load the certificate to be verified
    const char *certToVerify = "../testdata/tls/certificate/pem/ecdsa_sha256/client.pem";

    ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certToVerify, &cert);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    // Build certificate chain with on-demand CA loading from multiple paths
    ret = HITLS_X509_CertChainBuild(storeCtx, true, cert, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_NE(chain, NULL);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_StoreCtxFree(storeCtx);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_STORE_CTRL_GET_CERT_CHAIN_FUNC_TC018(void)
{
#ifdef HITLS_PKI_X509_VFY_CB
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    // Test getting certificate chain when it's NULL (before verification)
    HITLS_X509_List *certChain = NULL;
    int32_t ret =
        HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_CERT_CHAIN, &certChain, sizeof(HITLS_X509_List *));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(certChain, NULL);

    // Load test certificates to build a chain
    HITLS_X509_Cert *rootCert = NULL;
    HITLS_X509_Cert *leafCert = NULL;

    ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/asn1/rsa2048ssa-pss.crt", &rootCert);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/asn1/rsa2048ssa-pss.crt", &leafCert);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    // Add root certificate to store
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, rootCert, sizeof(HITLS_X509_Cert));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    // Create a certificate chain for verification
    HITLS_X509_List *inputChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(inputChain != NULL);

    // Add leaf certificate to chain
    int ref;
    ret = HITLS_X509_CertCtrl(leafCert, HITLS_X509_REF_UP, &ref, sizeof(int));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = BSL_LIST_AddElement(inputChain, leafCert, BSL_LIST_POS_END);
    ASSERT_EQ(ret, BSL_SUCCESS);

    // Perform certificate verification (this should populate the certificate chain during verification)
    ret = HITLS_X509_CertVerify(store, inputChain);
    // Note: The verification may fail due to test certificate issues, but we're testing chain storage

    // Test getting the certificate chain after verification (should be NULL as it's cleared after verification)
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_CERT_CHAIN, &certChain, sizeof(HITLS_X509_List *));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_EQ(certChain, NULL); // Chain is cleared after verification

    // Test invalid parameters
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_CERT_CHAIN, &certChain, sizeof(HITLS_X509_List *) - 1);
    ASSERT_NE(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(ret, HITLS_X509_ERR_INVALID_PARAM);

    ret = HITLS_X509_StoreCtxCtrl(NULL, HITLS_X509_STORECTX_GET_CERT_CHAIN, &certChain, sizeof(HITLS_X509_List *));
    ASSERT_NE(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(ret, HITLS_X509_ERR_INVALID_PARAM);

    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_CERT_CHAIN, NULL, sizeof(HITLS_X509_List *));
    ASSERT_NE(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(ret, HITLS_X509_ERR_INVALID_PARAM);

    // Test with manually set certificate chain (simulate verification process)
    store->certChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store->certChain != NULL);

    // Add a certificate to the chain
    ret = HITLS_X509_CertCtrl(leafCert, HITLS_X509_REF_UP, &ref, sizeof(int));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = BSL_LIST_AddElement(store->certChain, leafCert, BSL_LIST_POS_END);
    ASSERT_EQ(ret, BSL_SUCCESS);

    // Now test getting the certificate chain
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_CERT_CHAIN, &certChain, sizeof(HITLS_X509_List *));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(certChain, store->certChain);
    ASSERT_TRUE(certChain != NULL);
    ASSERT_EQ(BSL_LIST_COUNT(certChain), 1);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(rootCert);
    HITLS_X509_CertFree(leafCert);
    BSL_LIST_FREE(inputChain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

#ifdef HITLS_PKI_X509_VFY_CB
int32_t HITLS_X509_CheckCertTimeStub(HITLS_X509_StoreCtx *storeCtx, HITLS_X509_Cert *cert, int32_t depth, int64_t *time)
{
    (void)depth;
    int64_t start = 0;
    int64_t end = 0;
    HITLS_X509_ValidTime *validTime = &cert->tbs.validTime;
    if (time == NULL) {
        return HITLS_PKI_SUCCESS;
    }

    int32_t ret = BSL_SAL_DateToUtcTimeConvert(&validTime->start, &start);
    VFYCBK_FAIL_IF(ret != BSL_SUCCESS, storeCtx, cert, depth, HITLS_X509_ERR_VFY_GET_NOTBEFORE_FAIL);
    VFYCBK_FAIL_IF(start > *time, storeCtx, cert, depth, HITLS_X509_ERR_VFY_NOTBEFORE_IN_FUTURE);

    ret = BSL_SAL_DateToUtcTimeConvert(&validTime->end, &end);
    VFYCBK_FAIL_IF(ret != BSL_SUCCESS, storeCtx, cert, depth, HITLS_X509_ERR_VFY_GET_NOTAFTER_FAIL);
    VFYCBK_FAIL_IF(end < *time, storeCtx, cert, depth, HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED);
    return HITLS_PKI_SUCCESS;
}

int32_t CheckCertTimeGetNotBefore(HITLS_X509_StoreCtx *storeCtx, HITLS_X509_Cert *cert, int32_t depth, int64_t *time)
{
    cert->tbs.validTime.start.month = 13;
    return HITLS_X509_CheckCertTimeStub(storeCtx, cert, depth, time);
}

int32_t CheckCertTimeCheckNotBefore(HITLS_X509_StoreCtx *storeCtx, HITLS_X509_Cert *cert, int32_t depth, int64_t *time)
{
    cert->tbs.validTime.start.year += 10;
    cert->tbs.validTime.end.year += 10;
    return HITLS_X509_CheckCertTimeStub(storeCtx, cert, depth, time);
}

int32_t CheckCertTimeGetNotAfter(HITLS_X509_StoreCtx *storeCtx, HITLS_X509_Cert *cert, int32_t depth, int64_t *time)
{
    cert->tbs.validTime.end.month = 13;
    return HITLS_X509_CheckCertTimeStub(storeCtx, cert, depth, time);
}

int32_t CheckCertTimeCheckNotAfter(HITLS_X509_StoreCtx *storeCtx, HITLS_X509_Cert *cert, int32_t depth, int64_t *time)
{
    cert->tbs.validTime.start.year -= 10;
    cert->tbs.validTime.end.year -= 10;
    return HITLS_X509_CheckCertTimeStub(storeCtx, cert, depth, time);
}

static void TestReplace(int flag)
{
    switch (flag) {
        case HITLS_X509_ERR_VFY_GET_NOTBEFORE_FAIL:
            STUB_REPLACE(HITLS_X509_CheckCertTime, CheckCertTimeGetNotBefore);
            return;
        case HITLS_X509_ERR_VFY_NOTBEFORE_IN_FUTURE:
            STUB_REPLACE(HITLS_X509_CheckCertTime, CheckCertTimeCheckNotBefore);
            return;
        case HITLS_X509_ERR_VFY_GET_NOTAFTER_FAIL:
            STUB_REPLACE(HITLS_X509_CheckCertTime, CheckCertTimeGetNotAfter);
            return;
        case HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED:
            STUB_REPLACE(HITLS_X509_CheckCertTime, CheckCertTimeCheckNotAfter);
            return;
        default:
            return;
    }
}

static int32_t X509_STORECTX_VerifyCbStub2(int32_t err, HITLS_X509_StoreCtx *ctx)
{
    switch (err) {
        case HITLS_X509_ERR_VFY_GET_NOTBEFORE_FAIL:
        case HITLS_X509_ERR_VFY_NOTBEFORE_IN_FUTURE:
        case HITLS_X509_ERR_VFY_GET_NOTAFTER_FAIL:
        case HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED:
        case HITLS_X509_ERR_VFY_GET_THISUPDATE_FAIL:
        case HITLS_X509_ERR_VFY_THISUPDATE_IN_FUTURE:
        case HITLS_X509_ERR_VFY_GET_NEXTUPDATE_FAIL:
        case HITLS_X509_ERR_VFY_NEXTUPDATE_EXPIRED:
            return err - HITLS_X509_ERR_TIME_EXPIRED + 1;
        case HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND:
            if (ctx->curDepth != 0 || ctx->curCert == NULL) {
                return -1;
            }
            return -2;
        default:
            return 0;
    }
}

static int32_t X509StoreCtrlCbk2(HITLS_X509_StoreCtx *store, int cbkflag)
{
    if (cbkflag == 0) {
        return HITLS_PKI_SUCCESS;
    }
    X509_STORECTX_VerifyCb cbk = NULL;
    switch (cbkflag) {
        case HITLS_X509_ERR_VFY_GET_NOTBEFORE_FAIL:
        case HITLS_X509_ERR_VFY_NOTBEFORE_IN_FUTURE:
        case HITLS_X509_ERR_VFY_GET_NOTAFTER_FAIL:
        case HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED:
        case HITLS_X509_ERR_VFY_GET_THISUPDATE_FAIL:
        case HITLS_X509_ERR_VFY_THISUPDATE_IN_FUTURE:
        case HITLS_X509_ERR_VFY_GET_NEXTUPDATE_FAIL:
        case HITLS_X509_ERR_VFY_NEXTUPDATE_EXPIRED:
        case HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND:
            cbk = X509_STORECTX_VerifyCbStub2;
            break;
        default:
            return HITLS_PKI_SUCCESS;
    }
    return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB, cbk, sizeof(X509_STORECTX_VerifyCb));
}
#endif

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_CBK_FUNC_TC001(int flag, int ecp)
{
#ifdef HITLS_PKI_X509_VFY_CB
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_Cert *ca = NULL;
    if (flag != HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND) {
        ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/inter.der", store, &ca),
                  HITLS_PKI_SUCCESS);
    }
    HITLS_X509_Cert *entity = NULL;
    ASSERT_TRUE(HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/end.der", store, &entity) !=
                HITLS_PKI_SUCCESS);
    if (flag != HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND) {
        ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 1);
    }
    TestErrClear();
    HITLS_X509_List *chain = NULL;
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/ca.der", store, &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);
    if (flag != HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND) {
        ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 2);
    }
    ASSERT_EQ(X509StoreCtrlCbk2(store, flag), HITLS_PKI_SUCCESS);
    int64_t timeval = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &timeval, sizeof(timeval)),
              HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    TestReplace(flag);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), ecp);

EXIT:
    STUB_RESTORE(HITLS_X509_CheckCertTime);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    BSL_GLOBAL_DeInit();
#else
    (void)flag;
    (void)ecp;
    SKIP_TEST();
#endif
}
/* END_CASE */

#ifdef HITLS_PKI_X509_VFY_CB
static int32_t X509StoreCbk3(int32_t err, HITLS_X509_StoreCtx *ctx)
{
    (void)ctx;
    if (err == HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND) {
        return 0;
    }
    return err;
}
static int32_t X509StoreCtrlCbk3(HITLS_X509_StoreCtx *store, int cbkflag)
{
    if (cbkflag == 0) {
        return HITLS_PKI_SUCCESS;
    }
    X509_STORECTX_VerifyCb cbk = X509StoreCbk3;
    return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB, cbk, sizeof(X509_STORECTX_VerifyCb));
}

static int32_t g_x509VfyTrustErrCbkExpectedErr = HITLS_PKI_SUCCESS;
static uint32_t g_x509VfyTrustErrCbkSeenExpected = 0;
static uint32_t g_x509VfyTrustErrCbkSeenUnexpected = 0;

static int32_t X509VfyTrustErrCbk(int32_t err, HITLS_X509_StoreCtx *ctx)
{
    (void)ctx;
    if (err == HITLS_PKI_SUCCESS) {
        return HITLS_PKI_SUCCESS;
    }
    TestErrClear();
    if (err == g_x509VfyTrustErrCbkExpectedErr) {
        g_x509VfyTrustErrCbkSeenExpected++;
        return HITLS_PKI_SUCCESS;
    }
    g_x509VfyTrustErrCbkSeenUnexpected++;
    return err;
}

static int32_t X509AddCertFileToChainTest(HITLS_X509_List *chain, char *path, HITLS_X509_Cert **cert)
{
    if (path == NULL || strlen(path) == 0) {
        return HITLS_PKI_SUCCESS;
    }
    int32_t ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, path, cert);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    return X509_AddCertToChainTest(chain, *cert);
}
#endif

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_CBK_FUNC_TC002(int flag, int ecp)
{
#ifdef HITLS_PKI_X509_VFY_CB
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_Cert *ca = NULL;
    if (flag != HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND) {
        ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/inter.der", store, &ca),
                  HITLS_PKI_SUCCESS);
    }
    HITLS_X509_Cert *entity = NULL;
    ASSERT_TRUE(HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/end.der", store, &entity) !=
                HITLS_PKI_SUCCESS);
    if (flag != HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND) {
        ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 1);
    }
    TestErrClear();
    HITLS_X509_List *chain = NULL;
    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/ca.der", store, &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);
    if (flag != HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND) {
        ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 2);
    }
    ASSERT_EQ(X509StoreCtrlCbk3(store, flag), HITLS_PKI_SUCCESS);
    int64_t timeval = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &timeval, sizeof(timeval)),
              HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), ecp);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    BSL_GLOBAL_DeInit();
#else
    (void)flag;
    (void)ecp;
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_BUILD_CERT_CHAIN_CBK_FUNC_TC003(char *leafPath, char *issuerPath, char *rootPath, char *trustPath,
    int firstRet, int cbkErr)
{
#ifdef HITLS_PKI_X509_VFY_CB
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(chain != NULL);
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_Cert *issuer = NULL;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *trust = NULL;

    ASSERT_EQ(X509AddCertFileToChainTest(chain, leafPath, &leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509AddCertFileToChainTest(chain, issuerPath, &issuer), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509AddCertFileToChainTest(chain, rootPath, &root), HITLS_PKI_SUCCESS);
    if (trustPath != NULL && strlen(trustPath) > 0) {
        ASSERT_EQ(HITLS_AddCertToStoreTest(trustPath, store, &trust), HITLS_PKI_SUCCESS);
    }

    uint64_t flag = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), firstRet);
    TestErrClear();

    g_x509VfyTrustErrCbkExpectedErr = cbkErr;
    g_x509VfyTrustErrCbkSeenExpected = 0;
    g_x509VfyTrustErrCbkSeenUnexpected = 0;
    X509_STORECTX_VerifyCb cbk = X509VfyTrustErrCbk;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB, cbk, sizeof(cbk)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(g_x509VfyTrustErrCbkSeenExpected > 0);
    ASSERT_EQ(g_x509VfyTrustErrCbkSeenUnexpected, 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(issuer);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(trust);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    BSL_GLOBAL_DeInit();
#else
    (void)leafPath;
    (void)issuerPath;
    (void)rootPath;
    (void)trustPath;
    (void)firstRet;
    (void)cbkErr;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test SDV_X509_VERIFY_SELF_SIGNED_DEVICE_CERT_CBK_FUNC_TC001
 * @title Verify a peer-provided self-signed device certificate accepted by the verify callback.
 * @precon nan
 * @brief Build and verify a peer chain containing only a self-signed device certificate. Confirm that verification
 *        first reports an untrusted self-issued certificate, then succeeds when the callback accepts that error.
 * @expect The callback observes only the expected chain-building error and certificate verification succeeds.
 */
/* BEGIN_CASE */
void SDV_X509_VERIFY_SELF_SIGNED_DEVICE_CERT_CBK_FUNC_TC001(char *certPath)
{
#ifdef HITLS_PKI_X509_VFY_CB
    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    HITLS_X509_Cert *deviceCert = NULL;
    ASSERT_TRUE(store != NULL);
    ASSERT_TRUE(chain != NULL);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certPath, &deviceCert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, deviceCert), HITLS_PKI_SUCCESS);

    uint64_t flag = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_SELF_ISSUED_CERT_IN_CHAIN);
    TestErrClear();

    g_x509VfyTrustErrCbkExpectedErr = HITLS_X509_ERR_VFY_SELF_ISSUED_CERT_IN_CHAIN;
    g_x509VfyTrustErrCbkSeenExpected = 0;
    g_x509VfyTrustErrCbkSeenUnexpected = 0;
    X509_STORECTX_VerifyCb cbk = X509VfyTrustErrCbk;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB, cbk, sizeof(cbk)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    ASSERT_EQ(g_x509VfyTrustErrCbkSeenExpected, 1);
    ASSERT_EQ(g_x509VfyTrustErrCbkSeenUnexpected, 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(deviceCert);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    BSL_GLOBAL_DeInit();
#else
    (void)certPath;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test SDV_X509_VERIFY_EXPIRED_SELF_ISSUED_CERT_CBK_FUNC_TC001
 * @title Verify time checking for a callback-accepted self-issued device certificate.
 * @precon nan
 * @brief Set the verification time after the device certificate expires and confirm that time validation rejects it,
 *        then disable time checking and verify the same single-certificate peer chain again.
 * @expect Expiration is not bypassed by accepting the self-issued error, but verification succeeds when time checking
 *         is explicitly disabled.
 */
/* BEGIN_CASE */
void SDV_X509_VERIFY_EXPIRED_SELF_ISSUED_CERT_CBK_FUNC_TC001(char *certPath)
{
#ifdef HITLS_PKI_X509_VFY_CB
    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    HITLS_X509_Cert *deviceCert = NULL;
    ASSERT_TRUE(store != NULL);
    ASSERT_TRUE(chain != NULL);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certPath, &deviceCert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, deviceCert), HITLS_PKI_SUCCESS);

    g_x509VfyTrustErrCbkExpectedErr = HITLS_X509_ERR_VFY_SELF_ISSUED_CERT_IN_CHAIN;
    g_x509VfyTrustErrCbkSeenExpected = 0;
    g_x509VfyTrustErrCbkSeenUnexpected = 0;
    X509_STORECTX_VerifyCb cbk = X509VfyTrustErrCbk;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB, cbk, sizeof(cbk)),
        HITLS_PKI_SUCCESS);

    int64_t expiredTime = 0;
    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&deviceCert->tbs.validTime.end, &expiredTime), BSL_SUCCESS);
    expiredTime++;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &expiredTime, sizeof(expiredTime)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED);
    ASSERT_EQ(g_x509VfyTrustErrCbkSeenExpected, 1);
    ASSERT_EQ(g_x509VfyTrustErrCbkSeenUnexpected, 1);
    TestErrClear();

    uint64_t flag = HITLS_X509_VFY_FLAG_TIME;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flag, sizeof(flag)),
        HITLS_PKI_SUCCESS);
    flag = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)),
        HITLS_PKI_SUCCESS);
    g_x509VfyTrustErrCbkSeenExpected = 0;
    g_x509VfyTrustErrCbkSeenUnexpected = 0;
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    ASSERT_EQ(g_x509VfyTrustErrCbkSeenExpected, 1);
    ASSERT_EQ(g_x509VfyTrustErrCbkSeenUnexpected, 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(deviceCert);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    BSL_GLOBAL_DeInit();
#else
    (void)certPath;
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VERIFY_CERT_CHAIN_FUNC_TC001(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *entity = NULL;
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/ca.der", store, &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/rsa-pss-v3/inter.der", store, &ca), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 2);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-pss-v3/end.der", &entity),
              HITLS_PKI_SUCCESS);
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(chain != NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, entity), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, ca), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    HITLS_X509_CertExt *certExt = (HITLS_X509_CertExt *)ca->tbs.ext.extData;
    certExt->extFlags &= ~HITLS_X509_EXT_FLAG_BCONS;
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_INTERCA_INVALID_BCONS);
    certExt->extFlags |= HITLS_X509_EXT_FLAG_BCONS;
    certExt->isCa = false;
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_INTERCA_INVALID_BCONS);
    certExt->isCa = true;
    certExt->extFlags |= HITLS_X509_EXT_FLAG_KUSAGE;
    certExt->keyUsage &= ~HITLS_X509_EXT_KU_KEY_CERT_SIGN;
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_KU_NO_CERTSIGN);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_BUILD_MLDSA_CERT_CHAIN_FUNC_TC001(void)
{
    static const uint32_t validKeyUsage[] = {
        HITLS_X509_EXT_KU_DIGITAL_SIGN,
        HITLS_X509_EXT_KU_NON_REPUDIATION,
        HITLS_X509_EXT_KU_CRL_SIGN,
        HITLS_X509_EXT_KU_DIGITAL_SIGN | HITLS_X509_EXT_KU_NON_REPUDIATION,
    };
    static const uint32_t invalidKeyUsage[] = {
        0,
        HITLS_X509_EXT_KU_KEY_CERT_SIGN,
        HITLS_X509_EXT_KU_KEY_ENCIPHERMENT,
        HITLS_X509_EXT_KU_DATA_ENCIPHERMENT,
        HITLS_X509_EXT_KU_KEY_AGREEMENT,
        HITLS_X509_EXT_KU_ENCIPHER_ONLY,
        HITLS_X509_EXT_KU_DECIPHER_ONLY,
        HITLS_X509_EXT_KU_DIGITAL_SIGN | HITLS_X509_EXT_KU_KEY_ENCIPHERMENT,
    };
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    int64_t initialVerifyTime = 1781481600;
    ASSERT_EQ(
        HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &initialVerifyTime, sizeof(initialVerifyTime)),
        HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *ca = NULL;
    int64_t verifyTime = 1780272000; /* 2026-06-01 UTC, inside the fixed ML-DSA chain's validity. */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)),
              HITLS_PKI_SUCCESS);
    int32_t ret = HITLS_AddCertToStoreTest("../testdata/cert/chain/mldsa-v3/inter.crt", store, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *entity = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/mldsa-v3/end.crt", &entity),
              HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *entityWithInvalidKu = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
                                       "../testdata/cert/chain/mldsa-v3/end_with_invalid_key_usage.crt",
                                       &entityWithInvalidKu),
              HITLS_PKI_SUCCESS);
    HITLS_X509_List *chain = NULL;
    ret = HITLS_X509_CertChainBuild(store, false, entity, &chain);
    ASSERT_TRUE(ret == HITLS_PKI_SUCCESS);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/mldsa-v3/root.crt", store, &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);

    HITLS_X509_CertExt *entityExt = (HITLS_X509_CertExt *)entity->tbs.ext.extData;
    ASSERT_NE(entityExt, NULL);
    uint32_t savedExtFlags = entityExt->extFlags;
    uint32_t savedKeyUsage = entityExt->keyUsage;
    entityExt->extFlags |= HITLS_X509_EXT_FLAG_KUSAGE;
    for (uint32_t i = 0; i < sizeof(validKeyUsage) / sizeof(validKeyUsage[0]); i++) {
        entityExt->keyUsage = validKeyUsage[i];
        ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    for (uint32_t i = 0; i < sizeof(invalidKeyUsage) / sizeof(invalidKeyUsage[0]); i++) {
        entityExt->keyUsage = invalidKeyUsage[i];
        ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_EXT_KU);
        TestErrClear();
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    entityExt->extFlags &= ~HITLS_X509_EXT_FLAG_KUSAGE;
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    entityExt->extFlags = savedExtFlags;
    entityExt->keyUsage = savedKeyUsage;

    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entityWithInvalidKu, &chain), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_EXT_KU);
    TestErrClear();
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    HITLS_X509_CertFree(entityWithInvalidKu);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_BUILD_SLHDSA_CERT_CHAIN_FUNC_TC001(char *variant)
{
    char rootPath[256] = {0};
    char interPath[256] = {0};
    char endPath[256] = {0};
    int ret = snprintf(rootPath, sizeof(rootPath), "../testdata/cert/chain/slhdsa/%s/root.crt", variant);
    ASSERT_TRUE(ret > 0 && (size_t)ret < sizeof(rootPath));
    ret = snprintf(interPath, sizeof(interPath), "../testdata/cert/chain/slhdsa/%s/inter.crt", variant);
    ASSERT_TRUE(ret > 0 && (size_t)ret < sizeof(interPath));
    ret = snprintf(endPath, sizeof(endPath), "../testdata/cert/chain/slhdsa/%s/end.crt", variant);
    ASSERT_TRUE(ret > 0 && (size_t)ret < sizeof(endPath));

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    int64_t verifyTime = 1767225600; /* 2026-01-01 00:00:00 UTC, inside the chain validity */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)),
        HITLS_PKI_SUCCESS);

    // Step 1: Add intermediate CA to store
    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_AddCertToStoreTest(interPath, store, &inter), HITLS_PKI_SUCCESS);

    // Step 2: Parse end entity certificate
    HITLS_X509_Cert *entity = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, endPath, &entity), HITLS_PKI_SUCCESS);

    // Step 3: Build certificate chain (should succeed)
    HITLS_X509_List *chain = NULL;
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);

    // Step 4: Add root CA to store
    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_AddCertToStoreTest(rootPath, store, &root), HITLS_PKI_SUCCESS);

    // Step 5: Rebuild certificate chain (should contain full chain)
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);

    // Step 6: Verify certificate chain (should succeed)
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);

    // Step 7: Test invalid key usage certificates (only for sha2_128s variant)
    if (strcmp(variant, "sha2_128s") == 0) {
        // Test 7a: Certificate with forbidden key usage (keyEncipherment)
        HITLS_X509_Cert *entityInvalidKu = NULL;
        char invalidKuPath[256];
        ret = snprintf(invalidKuPath, sizeof(invalidKuPath),
                         "../testdata/cert/chain/slhdsa/%s/end_invalid_ku.crt", variant);
        ASSERT_TRUE(ret > 0 && (size_t)ret < sizeof(invalidKuPath));
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, invalidKuPath, &entityInvalidKu), HITLS_PKI_SUCCESS);

        ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entityInvalidKu, &chain), HITLS_PKI_SUCCESS);
        ASSERT_TRUE(TestIsErrStackEmpty());
        // Verification should fail due to forbidden keyEncipherment
        ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_EXT_KU);
        TestErrClear();
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
        HITLS_X509_CertFree(entityInvalidKu);

        // Test 7b: Certificate without the key usage extension
        HITLS_X509_Cert *entityMissingKu = NULL;
        char missingKuPath[256] = {0};
        ret = snprintf(missingKuPath, sizeof(missingKuPath),
                         "../testdata/cert/chain/slhdsa/%s/end_missing_ku.crt", variant);
        ASSERT_TRUE(ret > 0 && (size_t)ret < sizeof(missingKuPath));
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, missingKuPath, &entityMissingKu), HITLS_PKI_SUCCESS);

        ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entityMissingKu, &chain), HITLS_PKI_SUCCESS);
        // RFC 9909 section 6 applies only when keyUsage is present.
        ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
        HITLS_X509_CertFree(entityMissingKu);
    }

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @test SDV_X509_BUILD_MLKEM_CERT_CHAIN_FUNC_TC001
 * @title Test ML-KEM certificate chain build and verify
 * @precon ML-KEM certificate chain: root(ML-DSA-65) -> inter(ML-DSA-65) -> end(ML-KEM-768)
 * @brief
 *   1. Add intermediate CA to store
 *   2. Parse ML-KEM end entity certificate
 *   3. Build certificate chain
 *   4. Add root CA to store
 *   5. Rebuild and verify certificate chain
 *   6. Test invalid key usage (digitalSignature instead of keyEncipherment)
 *   7. Test missing key usage
 * @expect
 *   1. Certificate chain build should succeed
 *   2. Certificate chain verify should succeed for valid cert
 *   3. Certificate chain verify should fail for invalid keyUsage cert
 */
/* BEGIN_CASE */
void SDV_X509_BUILD_MLKEM_CERT_CHAIN_FUNC_TC001(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    // Step 1: Add intermediate CA to store
    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/mlkem/inter.crt", store, &inter), HITLS_PKI_SUCCESS);

    // Step 2: Parse ML-KEM end entity certificate
    HITLS_X509_Cert *entity = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/mlkem/end.crt", &entity),
              HITLS_PKI_SUCCESS);

    // Step 3: Build certificate chain (should succeed)
    HITLS_X509_List *chain = NULL;
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);

    // Step 4: Add root CA to store
    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/mlkem/root.crt", store, &root), HITLS_PKI_SUCCESS);

    // Step 5: Rebuild certificate chain (should contain full chain)
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);

    // Step 6: Verify certificate chain (should succeed)
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @test SDV_X509_VFY_MLKEM_KEYUSAGE_TC001
 * @title Test ML-KEM certificate keyUsage validation
 * @precon ML-KEM certificate chain with valid/invalid keyUsage certificates
 * @brief
 *   1. Test ML-KEM certificate with correct keyUsage (keyEncipherment only) - should pass
 *   2. Test ML-KEM certificate with invalid keyUsage (digitalSignature) - should fail
 *   3. Test ML-KEM certificate with missing keyUsage - behavior depends on implementation
 * @expect
 *   1. Valid keyUsage certificate verification succeeds
 *   2. Invalid keyUsage certificate verification fails with HITLS_X509_ERR_EXT_KU
 */
/* BEGIN_CASE */
void SDV_X509_VFY_MLKEM_KEYUSAGE_TC001(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    // Setup: Add CA certificates to store
    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/mlkem/inter.crt", store, &inter), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/mlkem/root.crt", store, &root), HITLS_PKI_SUCCESS);

    // Test 1: Valid keyUsage (keyEncipherment only) - should pass
    HITLS_X509_Cert *entityValid = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/mlkem/end.crt", &entityValid),
              HITLS_PKI_SUCCESS);
    HITLS_X509_List *chain = NULL;
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entityValid, &chain), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    chain = NULL;

    // Test 2: Invalid keyUsage (digitalSignature - forbidden for ML-KEM) - should fail
    HITLS_X509_Cert *entityInvalidKu = NULL;
    ASSERT_EQ(
        HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/mlkem/end_invalid_ku.crt", &entityInvalidKu),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entityInvalidKu, &chain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    // According to draft-ietf-lamps-kyber-certificates-11 Section 5:
    // ML-KEM certificates MUST have keyEncipherment as the ONLY key usage
    // digitalSignature is forbidden, verification should fail
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_EXT_KU);
    TestErrClear();
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    chain = NULL;

    // Test 3: Missing keyUsage - according to RFC 5280, keyUsage is OPTIONAL
    // If not present, no restrictions apply (verification should succeed)
    HITLS_X509_Cert *entityMissingKu = NULL;
    ASSERT_EQ(
        HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/mlkem/end_missing_ku.crt", &entityMissingKu),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entityMissingKu, &chain), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(entityValid);
    HITLS_X509_CertFree(entityInvalidKu);
    HITLS_X509_CertFree(entityMissingKu);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @test SDV_X509_VFY_COMPOSITE_MLDSA_KEYUSAGE_TC001
 * @title Test Composite ML-DSA certificate keyUsage representative validation
 * @precon Composite ML-DSA is enabled and one representative Composite cert sample is available
 * @brief
 *   1. Parse one representative Composite ML-DSA certificate sample.
 *   2. Reuse the parsed certificate object and modify keyUsage in memory.
 *   3. Verify representative allowed keyUsage cases, including single allowed bits and
 *      typical allowed-bit combinations.
 *   4. Verify that keyUsage = 0, representative forbidden bits alone, and representative
 *      allowed+forbidden mixed bitmaps all fail.
 *   5. Verify that omitting keyUsage still passes.
 * @expect
 *   1. Representative allowed keyUsage cases succeed.
 *   2. keyUsage = 0 fails with HITLS_X509_ERR_EXT_KU.
 *   3. Representative forbidden-only and allowed+forbidden mixed bitmaps fail with
 *      HITLS_X509_ERR_EXT_KU.
 *   4. Absent keyUsage succeeds.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_COMPOSITE_MLDSA_KEYUSAGE_TC001(void)
{
#ifndef HITLS_CRYPTO_COMPOSITE_SIGN
    SKIP_TEST();
#else
    const char *certPath = NULL;
    const uint32_t validKeyUsageCases[] = {
        HITLS_X509_EXT_KU_DIGITAL_SIGN,
        HITLS_X509_EXT_KU_NON_REPUDIATION,
        HITLS_X509_EXT_KU_KEY_CERT_SIGN,
        HITLS_X509_EXT_KU_CRL_SIGN,
        HITLS_X509_EXT_KU_DIGITAL_SIGN | HITLS_X509_EXT_KU_NON_REPUDIATION,
        HITLS_X509_EXT_KU_KEY_CERT_SIGN | HITLS_X509_EXT_KU_CRL_SIGN
    };
    const uint32_t invalidKeyUsageCases[] = {
        0,
        HITLS_X509_EXT_KU_KEY_ENCIPHERMENT,
        HITLS_X509_EXT_KU_KEY_AGREEMENT,
        HITLS_X509_EXT_KU_DIGITAL_SIGN | HITLS_X509_EXT_KU_KEY_ENCIPHERMENT,
        HITLS_X509_EXT_KU_CRL_SIGN | HITLS_X509_EXT_KU_DATA_ENCIPHERMENT
    };
    const uint32_t validCaseCnt = sizeof(validKeyUsageCases) / sizeof(validKeyUsageCases[0]);
    const uint32_t invalidCaseCnt = sizeof(invalidKeyUsageCases) / sizeof(invalidKeyUsageCases[0]);
    uint32_t i = 0;
#if defined(HITLS_CRYPTO_RSA)
    certPath = "../testdata/cert/asn1/composite_cert/mldsa44_rsa2048_pss_sha256_cert.pem";
#elif defined(HITLS_CRYPTO_ECDSA)
    certPath = "../testdata/cert/asn1/composite_cert/mldsa65_ecdsa_p256_sha512_cert.pem";
#elif defined(HITLS_CRYPTO_ED25519)
    certPath = "../testdata/cert/asn1/composite_cert/mldsa44_ed25519_sha512_cert.pem";
#else
    SKIP_TEST();
#endif
    HITLS_X509_StoreCtx *storeCtx = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_CertExt *certExt = NULL;
    HITLS_X509_List *chain = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certPath, &cert), HITLS_PKI_SUCCESS);

    certExt = (HITLS_X509_CertExt *)cert->tbs.ext.extData;
    ASSERT_NE(certExt, NULL);
    certExt->extFlags |= HITLS_X509_EXT_FLAG_KUSAGE;
    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, cert, BSL_LIST_POS_END), BSL_SUCCESS);
    cert = NULL;
    storeCtx = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(storeCtx, NULL);
    storeCtx->verifyParam.flags &= ~HITLS_X509_VFY_FLAG_SECBITS;

    for (i = 0; i < validCaseCnt; i++) {
        certExt->keyUsage = validKeyUsageCases[i];
        ASSERT_EQ(HITLS_X509_VerifyParamAndExt(storeCtx, chain), HITLS_PKI_SUCCESS);
        ASSERT_TRUE(TestIsErrStackEmpty());
    }
    for (i = 0; i < invalidCaseCnt; i++) {
        certExt->keyUsage = invalidKeyUsageCases[i];
        ASSERT_EQ(HITLS_X509_VerifyParamAndExt(storeCtx, chain), HITLS_X509_ERR_EXT_KU);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_X509_ERR_EXT_KU);
        ASSERT_TRUE(TestIsErrStackEmpty());
    }
    certExt->extFlags &= ~HITLS_X509_EXT_FLAG_KUSAGE;
    ASSERT_EQ(HITLS_X509_VerifyParamAndExt(storeCtx, chain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_FreeStoreCtxMock(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CertFree(cert);
#endif
}
/* END_CASE */

/**
 * @test SDV_X509_VFY_KEYCERTSIGN_BCONS_TC001
 * @brief Reject keyCertSign when basicConstraints.cA is absent or false.
 * @precon nan
 * @expect The extension check fails for either invalid combination.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_KEYCERTSIGN_BCONS_TC001(void)
{
#ifndef HITLS_CRYPTO_RSA
    SKIP_TEST();
#else
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_StoreCtx *storeCtx = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/ku_noeku_suite/rootca.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/ku_noeku_suite/ca.der", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(
        HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/ku_noeku_suite/ku_good_noeku.der", &leaf),
        HITLS_PKI_SUCCESS);
    HITLS_X509_CertExt *ext = (HITLS_X509_CertExt *)leaf->tbs.ext.extData;
    ASSERT_NE(ext, NULL);
    storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)),
              HITLS_PKI_SUCCESS);
    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf, BSL_LIST_POS_END), BSL_SUCCESS);
    leaf = NULL;
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    inter = NULL;
    ASSERT_EQ(BSL_LIST_AddElement(chain, root, BSL_LIST_POS_END), BSL_SUCCESS);
    root = NULL;

    ext->extFlags |= HITLS_X509_EXT_FLAG_KUSAGE;
    ext->keyUsage = HITLS_X509_EXT_KU_KEY_CERT_SIGN;
    ext->extFlags &= ~HITLS_X509_EXT_FLAG_BCONS;
    ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), HITLS_X509_ERR_EXT_KU);
    TestErrClear();
    ext->extFlags |= HITLS_X509_EXT_FLAG_BCONS;
    ext->isCa = false;
    ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), HITLS_X509_ERR_EXT_KU);
    TestErrClear();
EXIT:
    HITLS_X509_StoreCtxFree(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(leaf);
#endif
}
/* END_CASE */

// root(pathLen=0);leaf->inter->root;non-self-issued intermediate CA appears → expected PATHLEN_EXCEEDED
/* BEGIN_CASE */
void SDV_X509_VFY_PATHLEN_FAIL_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-v3/rootca.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-v3/ca.der", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-v3/cert.der", &leaf),
              HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf,  BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root,  BSL_LIST_POS_END), BSL_SUCCESS);

    // Set root BasicConstraints: isCa=true, maxPathLen=0
    HITLS_X509_CertExt *ext = (HITLS_X509_CertExt *)root->tbs.ext.extData;
    ASSERT_TRUE(ext != NULL);
    ext->extFlags  |= HITLS_X509_EXT_FLAG_BCONS;
    ext->isCa       = true;
    ext->maxPathLen = 0;

    // Put the same root into the truststore (it must come from the store to be a "trusted root")
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    // Disable strong CRL verification to avoid premature failure without CRL
    int64_t clr = (int64_t)HITLS_X509_VFY_FLAG_CRL_ALL;
#ifdef HITLS_X509_VFY_FLAG_CRL_DEV
    clr |= (int64_t)HITLS_X509_VFY_FLAG_CRL_DEV;
#endif
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clr,
        sizeof(clr)), HITLS_PKI_SUCCESS);

    // Disable security bit check (SECBITS) to avoid being intercepted before pathLen/EKU
    int64_t clrSec = (int64_t)HITLS_X509_VFY_FLAG_SECBITS;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrSec,
        sizeof(clrSec)), HITLS_PKI_SUCCESS);

    // Set the time
    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    // Inter(CA) fails even when pathLen=0
    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_PATHLEN_EXCEEDED);

EXIT:
    HITLS_X509_FreeStoreCtxMock(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

// root(pathLen=1),leaf->inter->root, allow 1 "non-self-issued intermediate CA", expect verification to succeed
/* BEGIN_CASE */
void SDV_X509_VFY_PATHLEN_PASS_TC002(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-v3/rootca.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-v3/ca.der", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-v3/cert.der", &leaf),
              HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf,  BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root,  BSL_LIST_POS_END), BSL_SUCCESS);

    HITLS_X509_CertExt *ext = (HITLS_X509_CertExt *)root->tbs.ext.extData;
    ASSERT_TRUE(ext != NULL);
    ext->extFlags  |= HITLS_X509_EXT_FLAG_BCONS;
    ext->isCa       = true;
    ext->maxPathLen = 1;

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int64_t clr = (int64_t)HITLS_X509_VFY_FLAG_CRL_ALL;
#ifdef HITLS_X509_VFY_FLAG_CRL_DEV
    clr |= (int64_t)HITLS_X509_VFY_FLAG_CRL_DEV;
#endif
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clr, sizeof(clr)),
              HITLS_PKI_SUCCESS);
    int64_t clrSec = (int64_t)HITLS_X509_VFY_FLAG_SECBITS;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrSec, sizeof(clrSec)),
              HITLS_PKI_SUCCESS);

    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_FreeStoreCtxMock(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

// root(maxPathLen = -1) is considered "unlimited" ,should pass
/* BEGIN_CASE */
void SDV_X509_VFY_PATHLEN_UNLIMITED_PASS_TC003(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-pss-v3/ca.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-pss-v3/inter.der", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/rsa-pss-v3/end.der", &leaf),
              HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf,  BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root,  BSL_LIST_POS_END), BSL_SUCCESS);

    HITLS_X509_CertExt *ext = (HITLS_X509_CertExt *)root->tbs.ext.extData;
    ASSERT_TRUE(ext != NULL);
    ext->extFlags  |= HITLS_X509_EXT_FLAG_BCONS;
    ext->isCa       = true;
    ext->maxPathLen = -1;

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int64_t clr = (int64_t)HITLS_X509_VFY_FLAG_CRL_ALL;
#ifdef HITLS_X509_VFY_FLAG_CRL_DEV
    clr |= (int64_t)HITLS_X509_VFY_FLAG_CRL_DEV;
#endif
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clr, sizeof(clr)),
              HITLS_PKI_SUCCESS);
    int64_t clrSec = (int64_t)HITLS_X509_VFY_FLAG_SECBITS;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrSec, sizeof(clrSec)),
              HITLS_PKI_SUCCESS);

    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_FreeStoreCtxMock(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* Ensure pathLenConstraint is rejected when the issuing CA lacks keyCertSign per RFC 5280. */
/* BEGIN_CASE */
void SDV_X509_VFY_PATHLEN_KEYCERTSIGN_MISSING_FAIL_TC004(void)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/anyEKU/rootca.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/anyEKU/ca.der", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/anyEKU/anyeku_good.der",
        &leaf), HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root, BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int64_t clr = (int64_t)HITLS_X509_VFY_FLAG_CRL_ALL;
#ifdef HITLS_X509_VFY_FLAG_CRL_DEV
    clr |= (int64_t)HITLS_X509_VFY_FLAG_CRL_DEV;
#endif
#ifdef HITLS_X509_VFY_FLAG_OCSP
    clr |= (int64_t)HITLS_X509_VFY_FLAG_OCSP;
#endif
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clr, sizeof(clr)),
              HITLS_PKI_SUCCESS);

    int64_t clrSec = (int64_t)HITLS_X509_VFY_FLAG_SECBITS;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrSec, sizeof(clrSec)),
              HITLS_PKI_SUCCESS);

    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    HITLS_X509_CertExt *interExt = (HITLS_X509_CertExt *)inter->tbs.ext.extData;
    ASSERT_TRUE(interExt != NULL);
    interExt->extFlags |= HITLS_X509_EXT_FLAG_BCONS;
    interExt->isCa = true;
    interExt->extFlags |= HITLS_X509_EXT_FLAG_KUSAGE;
    interExt->keyUsage &= ~HITLS_X509_EXT_KU_KEY_CERT_SIGN;

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_KU_NO_CERTSIGN);

EXIT:
    HITLS_X509_FreeStoreCtxMock(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

// Leaf: client_good.der (EKU=clientAuth, KU includes digitalSignature) → TLS_CLIENT should pass
/* BEGIN_CASE */
void SDV_X509_VFY_TLS_CLIENT_KU_EKU_BOTH_MATCH_PASS_TC01(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/rootca.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/ca.der", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/client_good.der", &leaf),
              HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf,  BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root,  BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    /* Disable CRL/OCSP, SECBITS interference; set usage to TLS_SERVER; set time */
    int64_t clr = (int64_t)HITLS_X509_VFY_FLAG_CRL_ALL;
#ifdef HITLS_X509_VFY_FLAG_CRL_DEV
    clr |= (int64_t)HITLS_X509_VFY_FLAG_CRL_DEV;
#endif
#ifdef HITLS_X509_VFY_FLAG_OCSP
    clr |= (int64_t)HITLS_X509_VFY_FLAG_OCSP;
#endif
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clr, sizeof(clr)),
              HITLS_PKI_SUCCESS);

    int64_t clrSec = (int64_t)HITLS_X509_VFY_FLAG_SECBITS;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrSec, sizeof(clrSec)),
              HITLS_PKI_SUCCESS);
    int32_t purpose = HITLS_X509_VFY_PURPOSE_TLS_CLIENT;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PURPOSE, &purpose, sizeof(purpose)),
              HITLS_PKI_SUCCESS);
    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_FreeStoreCtxMock(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

// Leaf: client_badku.der (EKU=clientAuth, but KU has no digitalSignature) → expect KU_UNMATCH
/* BEGIN_CASE */
void SDV_X509_VFY_TLS_CLIENT_EKU_ONLY_KU_MISSING_FAIL_TC02(void)
{
    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/rootca.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/ca.der", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/client_badku.der", &leaf),
              HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf,  BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root,  BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int64_t clr = (int64_t)HITLS_X509_VFY_FLAG_CRL_ALL;
#ifdef HITLS_X509_VFY_FLAG_CRL_DEV
    clr |= (int64_t)HITLS_X509_VFY_FLAG_CRL_DEV;
#endif
#ifdef HITLS_X509_VFY_FLAG_OCSP
    clr |= (int64_t)HITLS_X509_VFY_FLAG_OCSP;
#endif
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clr, sizeof(clr)),
              HITLS_PKI_SUCCESS);

    int64_t clrSec = (int64_t)HITLS_X509_VFY_FLAG_SECBITS;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrSec, sizeof(clrSec)),
              HITLS_PKI_SUCCESS);
    int32_t purpose = HITLS_X509_VFY_PURPOSE_TLS_CLIENT;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PURPOSE, &purpose, sizeof(purpose)),
              HITLS_PKI_SUCCESS);

    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_PURPOSE_UNMATCH);

EXIT:
    HITLS_X509_FreeStoreCtxMock(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

// Leaf: server_good.der (EKU=serverAuth, KU includes digitalSignature, keyEncipherment) → TLS_SERVER should pass
/* BEGIN_CASE */
void SDV_X509_VFY_TLS_SERVER_KU_EKU_BOTH_MATCH_PASS_TC03(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/rootca.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/ca.der", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/server_good.der", &leaf),
              HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf,  BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root,  BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int64_t clr = (int64_t)HITLS_X509_VFY_FLAG_CRL_ALL;
#ifdef HITLS_X509_VFY_FLAG_CRL_DEV
    clr |= (int64_t)HITLS_X509_VFY_FLAG_CRL_DEV;
#endif
#ifdef HITLS_X509_VFY_FLAG_OCSP
    clr |= (int64_t)HITLS_X509_VFY_FLAG_OCSP;
#endif
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clr, sizeof(clr)),
              HITLS_PKI_SUCCESS);

    int64_t clrSec = (int64_t)HITLS_X509_VFY_FLAG_SECBITS;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrSec, sizeof(clrSec)),
              HITLS_PKI_SUCCESS);
    int32_t purpose = HITLS_X509_VFY_PURPOSE_TLS_SERVER;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PURPOSE, &purpose, sizeof(purpose)),
              HITLS_PKI_SUCCESS);

    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_FreeStoreCtxMock(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

// Leaf: server_badku.der (EKU=serverAuth, but KU=nonRepudiation) → expecting KU_UNMATCH
/* BEGIN_CASE */
void SDV_X509_VFY_TLS_SERVER_EKU_ONLY_KU_MISSING_FAIL_TC04(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/rootca.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/ca.der", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/server_badku.der", &leaf),
              HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf,  BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root,  BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int64_t clr = (int64_t)HITLS_X509_VFY_FLAG_CRL_ALL;
#ifdef HITLS_X509_VFY_FLAG_CRL_DEV
    clr |= (int64_t)HITLS_X509_VFY_FLAG_CRL_DEV;
#endif
#ifdef HITLS_X509_VFY_FLAG_OCSP
    clr |= (int64_t)HITLS_X509_VFY_FLAG_OCSP;
#endif
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clr, sizeof(clr)),
              HITLS_PKI_SUCCESS);

    int64_t clrSec = (int64_t)HITLS_X509_VFY_FLAG_SECBITS;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrSec, sizeof(clrSec)),
              HITLS_PKI_SUCCESS);
    int32_t purpose = HITLS_X509_VFY_PURPOSE_TLS_SERVER;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PURPOSE, &purpose, sizeof(purpose)),
              HITLS_PKI_SUCCESS);

    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_PURPOSE_UNMATCH);

EXIT:
    HITLS_X509_FreeStoreCtxMock(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

// set any-purpose, certificate module does not verify any ext key usage of the certificate.
/* BEGIN_CASE */
void SDV_X509_VFY_ANYEKU_EKU_ALLOW_KU_MATCH_PASS_TC05(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/anyEKU/rootca.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/anyEKU/ca.der", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/anyEKU/anyeku_good.der",
        &leaf), HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf,  BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root,  BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int64_t clr = (int64_t)HITLS_X509_VFY_FLAG_CRL_ALL;
#ifdef HITLS_X509_VFY_FLAG_CRL_DEV
    clr |= (int64_t)HITLS_X509_VFY_FLAG_CRL_DEV;
#endif
#ifdef HITLS_X509_VFY_FLAG_OCSP
    clr |= (int64_t)HITLS_X509_VFY_FLAG_OCSP;
#endif
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clr, sizeof(clr)),
              HITLS_PKI_SUCCESS);

    int64_t clrSec = (int64_t)HITLS_X509_VFY_FLAG_SECBITS;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrSec, sizeof(clrSec)),
              HITLS_PKI_SUCCESS);
    int32_t purpose = HITLS_X509_VFY_PURPOSE_ANY;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PURPOSE, &purpose, sizeof(purpose)),
              HITLS_PKI_SUCCESS);

    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_FreeStoreCtxMock(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

// anyeku_badku.der: EKU=anyExtendedKeyUsage but KU=keyEncipherment(no digitalSignature) → expected KU_UNMATCH
/* BEGIN_CASE */
void SDV_X509_VFY_ANYEKU_KU_MISSING_FAIL_TC06(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/anyEKU/rootca.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/anyEKU/ca.der", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/eku_suite/anyEKU/anyeku_badku.der",
        &leaf), HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf,  BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root,  BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int64_t clr = (int64_t)HITLS_X509_VFY_FLAG_CRL_ALL;
#ifdef HITLS_X509_VFY_FLAG_CRL_DEV
    clr |= (int64_t)HITLS_X509_VFY_FLAG_CRL_DEV;
#endif
#ifdef HITLS_X509_VFY_FLAG_OCSP
    clr |= (int64_t)HITLS_X509_VFY_FLAG_OCSP;
#endif
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clr, sizeof(clr)),
              HITLS_PKI_SUCCESS);

    int64_t clrSec = (int64_t)HITLS_X509_VFY_FLAG_SECBITS;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrSec, sizeof(clrSec)),
              HITLS_PKI_SUCCESS);
    int32_t purpose = HITLS_X509_VFY_PURPOSE_TLS_CLIENT;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PURPOSE, &purpose, sizeof(purpose)),
              HITLS_PKI_SUCCESS);
    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_PURPOSE_UNMATCH);

EXIT:
    HITLS_X509_FreeStoreCtxMock(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

// Verify that KU checking is independent of EKU presence (RFC 5280 4.2.1.12).
// When EKU is absent, KU must still be enforced; when both KU and EKU are absent, purpose check passes.
/* BEGIN_CASE */
void SDV_X509_VFY_KU_NOEKU_PURPOSE_TC001(char *leafCertPath, int purpose, int expResult)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/ku_noeku_suite/rootca.der", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/ku_noeku_suite/ca.der", &inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, leafCertPath, &leaf), HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf,  BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root,  BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int32_t purposeVal = purpose;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PURPOSE, &purposeVal, sizeof(purposeVal)),
              HITLS_PKI_SUCCESS);

    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, expResult);

    if (expResult == HITLS_PKI_SUCCESS) {
        ASSERT_TRUE(TestIsErrStackEmpty());
    }

EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * Construct a certificate chain, ensure that the validity period of all certificates covers the current system time,
 * call HITLS_X509_CertVerify for verification, which should pass successfully
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CERT_TIME_CURRENT_PASS_TC001(void)
{
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    int64_t now = (int64_t)time(NULL);
    uint64_t flag = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;

    // Prepare store and chain
    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store != NULL && chain != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/root_current.der", &root), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/inter_current.der", &inter), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/leaf_current.der", &leaf), 0);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root, BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)), 0);

    // By default, the system time is used to check the cert validity period
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);

    // Set the flag to skip the validity period check
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);

    // Use the configured time to check the validity period
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * Mock the system time source to return Unix epoch, and the default certificate
 * time check should treat it as an invalid current time.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CERT_TIME_SYS_TIME_ZERO_FAIL_TC001(void)
{
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_List *chain = NULL;
    bool isStubbed = false;

    TestMemInit();
    store = HITLS_X509_StoreCtxNew();
    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store != NULL && chain != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/root_current.der", &root), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/inter_current.der", &inter), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/leaf_current.der", &leaf), 0);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)), 0);

    STUB_REPLACE(BSL_SAL_CurrentSysTimeGet, STUB_BSL_SAL_CurrentSysTimeGet_Zero);
    isStubbed = true;
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), BSL_SAL_TIME_SYS_ERROR);
    STUB_RESTORE(BSL_SAL_CurrentSysTimeGet);
    isStubbed = false;
    TestErrClear();

    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    if (isStubbed) {
        STUB_RESTORE(BSL_SAL_CurrentSysTimeGet);
    }
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * Construct an expired certificate chain and set the verification parameter verifyParam.
 * time to a historical moment within the certificate's validity period. Verification should succeed.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CERT_TIME_HISTORY_PASS_TC001(void)
{
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    int64_t start = 0;
    int64_t end = 0;
    int64_t history;
    uint64_t flag = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;

    // Prepare store and chain
    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store != NULL && chain != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/root_expired.der", &root), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/inter_expired.der", &inter), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/leaf_expired.der", &leaf), 0);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root, BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)), 0);

    // By default, the system time is used to check the cert validity period
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED);
    (void)BSL_ERR_PopToMark();

    // Set the flag to skip the validity period check
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);

    // Use the configured time to check the validity period
    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&leaf->tbs.validTime.start, &start), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&leaf->tbs.validTime.end, &end), BSL_SUCCESS);
    history = start + (end - start) / 2;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &history, sizeof(history)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * Using the same certificate chain, if the verification time is set to later than notAfter or
 * earlier than notBefore, the validator should reject the request and return a time-related error code.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CERT_TIME_OUT_OF_RANGE_FAIL_TC001(void)
{
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    int64_t start = 0;
    int64_t end = 0;
    int64_t before;
    int64_t after;
    uint64_t flag = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;

    // Prepare store and chain
    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store != NULL && chain != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/root_expired.der", &root), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/inter_expired.der", &inter), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/leaf_expired.der", &leaf), 0);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root, BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)), 0);

    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&leaf->tbs.validTime.start, &start), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&leaf->tbs.validTime.end, &end), BSL_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

    // By default, the system time is used to check the cert validity period
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED);
    (void)BSL_ERR_PopToMark();

    // Set the flag to skip the validity period check
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);

    // Use the configured time to check the validity period
    before = start - 60;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &before, sizeof(before)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_NOTBEFORE_IN_FUTURE);
    after = end + 60;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &after, sizeof(after)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

static int VerifyAtTime(HITLS_X509_StoreCtx *store, HITLS_X509_List *chain, int64_t t)
{
    int ret;
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t));
    if (ret != HITLS_PKI_SUCCESS) {
        return -1;
    }

    ret = HITLS_X509_CertVerify(store, chain);
    if (ret != HITLS_PKI_SUCCESS) {
        return -1;
    }

    return HITLS_PKI_SUCCESS;
}
/**
 * Leaf certificate: verification time equal to notBefore/notAfter is treated as valid.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CERT_TIME_BOUNDARY_PASS_TC001(void)
{
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    int64_t start = 0;
    int64_t end = 0;

    // Prepare store and chain
    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store != NULL && chain != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/root_expired.der", &root), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/inter_expired.der", &inter), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/leaf_expired.der", &leaf), 0);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf),  HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root),  HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)), 0);

    // Use the configured time to check the validity period
    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&leaf->tbs.validTime.start, &start), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&leaf->tbs.validTime.end, &end), BSL_SUCCESS);

    int vret = VerifyAtTime(store, chain, start);
    ASSERT_EQ(vret, HITLS_PKI_SUCCESS);

    vret = VerifyAtTime(store, chain, end);
    ASSERT_EQ(vret, HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(leaf);
}
/* END_CASE */

/**
 * Intermediate CA certificate: verification time equal to notBefore/notAfter is treated as valid.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CERT_TIME_BOUNDARY_PASS_TC002(void)
{
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    int64_t start = 0;
    int64_t end = 0;

    // Prepare store and chain
    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store != NULL && chain != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/root_expired.der", &root), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/inter_expired.der", &inter), 0);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)), 0);

    // Use the configured time to check the validity period
    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&inter->tbs.validTime.start, &start), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&inter->tbs.validTime.end, &end), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &start, sizeof(start)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &end, sizeof(end)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(inter);
}
/* END_CASE */

/**
 * Root CA certificate: verification time equal to notBefore/notAfter is treated as valid.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CERT_TIME_BOUNDARY_PASS_TC003(void)
{
    HITLS_X509_Cert *root = NULL;
    int64_t start = 0;
    int64_t end = 0;

    // Prepare store and chain
    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store != NULL && chain != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/root_expired.der", &root), 0);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)), 0);

    // Use the configured time to check the validity period
    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&root->tbs.validTime.start, &start), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&root->tbs.validTime.end, &end), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &start, sizeof(start)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &end, sizeof(end)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/**
 * RFC 5280: when a certificate uses the no-well-defined-expiration notAfter
 * value 99991231235959Z, the issuer must ensure that no valid certification
 * path exists after status maintenance terminates. Verify that a leaf with
 * this notAfter value still fails after the issuer CA certificate expires.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CERT_TIME_LEAF_9999_CA_EXPIRED_FAIL_TC001(void)
{
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    int64_t interEnd = 0;
    BSL_TIME noWellDefinedExpiration = {9999, 12, 31, 23, 59, 0, 59, 0};

    TestMemInit();
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store != NULL && chain != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/root_expired.der", &root), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/inter_expired.der", &inter), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/time/leaf_expired.der", &leaf), 0);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf),  HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root),  HITLS_PKI_SUCCESS);

    leaf->tbs.validTime.end = noWellDefinedExpiration;
    leaf->tbs.validTime.flag &= ~BSL_TIME_AFTER_IS_UTC;

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)), 0);
    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&inter->tbs.validTime.end, &interEnd), BSL_SUCCESS);
    interEnd += 60;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &interEnd, sizeof(interEnd)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(leaf);
}
/* END_CASE */


/**
 * Constructing a certificate chain where the intermediate CA certificate contains an unsupported
 * but non-critical extension (e.g., Policy Mappings) and verifying the expected result succeeds.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_EXT_UNSUPPORTED_NONCRIT_EXT_PASS_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/ext/root_ext.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/ext/inter_policy_noncrit.der", &inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/ext/leaf_ext_via_noncrit.der", &leaf), HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root, BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * Constructing a certificate chain where the leaf certificate or intermediate CA certificate contains
 * an unsupported extension marked as critical (such as Policy Mappings) will result in verification failure.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_EXT_UNSUPPORTED_CRIT_EXT_FAIL_TC001(void)
{
    TestMemInit();

    uint32_t secBits = 128;
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/ext/root_ext.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/ext/inter_policy_critical.der", &inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/ext/leaf_ext_via_critical.der", &leaf), HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root, BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_PROCESS_CRITICALEXT);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &secBits, sizeof(secBits)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_CHECK_SECBITS);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * Construct a certificate chain that includes supported extensions (such as the Basic Constraints extension)
 * and tests them for cases where they are marked as critical and non-critical, respectively,
 * with the expectation that validation will succeed.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_EXT_SUPPORTED_EXT_PASS_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *leafNonCrit = NULL;
    HITLS_X509_Cert *leafCrit = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/ext/root_ext.der", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/ext/leaf_support_noncrit.der", &leafNonCrit), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/ext/leaf_support_critical.der", &leafCrit), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leafNonCrit), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);


    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    chain = NULL;

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leafCrit), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CertFree(leafCrit);
    HITLS_X509_CertFree(leafNonCrit);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/**
 * Build a full trust anchor -> intermediate -> end-entity chain and verify binding succeeds.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CERT_CHAIN_BINDING_PASS_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_List *chain = NULL;

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/certVer/certVer_root.pem", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/certVer/certVer_inter.pem", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/certVer/certVer_leaf.pem", &leaf),
              HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/**
 * The target certificate has a tampered signature and must fail signature verification.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CERT_CHAIN_BINDING_FAIL_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leafTampered = NULL;
    HITLS_X509_List *chain = NULL;

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/certVer/certVer_root.pem", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/certVer/certVer_inter.pem", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_leaf_tampered.pem", &leafTampered), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leafTampered), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_CERT_SIGN_FAIL);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leafTampered);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/**
 * Target certificate is itself a CA; the verifier must still succeed for a valid chain.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CA_CHAIN_BINDING_PASS_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *targetCa = NULL;
    HITLS_X509_List *chain = NULL;

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/certVer/certVer_root.pem", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/certVer/certVer_inter.pem", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_target_ca.pem", &targetCa), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, targetCa), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(targetCa);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/**
 * Tampered CA target must fail signature verification even when chain building succeeds.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CA_CHAIN_BINDING_FAIL_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *targetCaTampered = NULL;
    HITLS_X509_List *chain = NULL;

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/certVer/certVer_root.pem", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/certVer/certVer_inter.pem", &inter),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_target_ca_tampered.pem", &targetCaTampered), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, targetCaTampered), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_CERT_SIGN_FAIL);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(targetCaTampered);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_AKI_SKI_KEYID_PASS_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_root.pem", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)),
              HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_inter.pem", &inter),
              HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/akiski_suite/aki_leaf_keymatch.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_AKI_SKI_KEYID_FAIL_TC002(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_root.pem", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)),
              HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_inter.pem", &inter),
              HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/akiski_suite/aki_leaf_keymismatch.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_AKI_SKI_UPPER_SKI_MISSING_PASS_TC003(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_root.pem", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)),
              HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/akiski_suite/aki_inter_noski.pem", &inter), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/akiski_suite/aki_leaf_parent_noski_match.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_AKI_SKI_LOWER_AKI_MISSING_PASS_TC004(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_root.pem", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)),
              HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_inter.pem", &inter),
              HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/akiski_suite/aki_leaf_noaki.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_AKI_SKI_ISSUER_SERIAL_FAIL_TC006(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_root.pem", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)),
              HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_inter.pem", &inter),
              HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/akiski_suite/aki_leaf_issuer_serial_mismatch.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_AKI_SKI_CRITICAL_PASS_TC007(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_root.pem", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)),
              HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_inter.pem", &inter),
              HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/akiski_suite/aki_leaf_critical.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_AKI_SKI_MULTILEVEL_PASS_TC008(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_root.pem", &root),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)),
              HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/akiski_suite/aki_inter.pem", &inter),
              HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *subinter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/akiski_suite/aki_subinter.pem", &subinter), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/akiski_suite/aki_leaf_multilevel.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, subinter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(subinter);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_NOAKID_CERT_PASS_TC009(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/akiski_suite/root_cert.pem", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/akiski_suite/ca_cert.pem", &inter), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/akiski_suite/device_cert.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t verifyTime = 1767225600; /* 2026-01-01 00:00:00 UTC, inside the chain validity */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)),
        HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_BC_MISSING_FAIL_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/bc_root_general.pem", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/bc_inter_missing_bc.pem", &inter), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/bc_leaf_missing_bc.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_INTERCA_INVALID_BCONS);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_BC_CA_FALSE_FAIL_TC002(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/bc_root_general.pem", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/bc_inter_ca_false.pem", &inter), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/bc_leaf_ca_false.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_INTERCA_INVALID_BCONS);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_BC_PATHLEN_ROOT_LIMIT_FAIL_TC003(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_root_pl1.pem", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter1 = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_inter_lvl1.pem", &inter1), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *inter2 = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_inter_lvl2.pem", &inter2), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_leaf_pl_exceed.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter2), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_PATHLEN_EXCEEDED);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter2);
    HITLS_X509_CertFree(inter1);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_BC_PATHLEN_MULTI_LIMIT_FAIL_TC004(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_multi_root.pem", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter1 = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_multi_inter1.pem", &inter1), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *inter2 = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_multi_inter2.pem", &inter2), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *inter3 = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_multi_inter3.pem", &inter3), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_multi_leaf.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter3), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter2), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_PATHLEN_EXCEEDED);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter3);
    HITLS_X509_CertFree(inter2);
    HITLS_X509_CertFree(inter1);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_DEPTH_CHAINLEN_PASS_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/depth_suite/depth_root.pem", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int32_t maxDepth = 3;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_DEPTH,
        &maxDepth, sizeof(maxDepth)), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter1 = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/depth_suite/depth_inter1.pem", &inter1), HITLS_PKI_SUCCESS);
    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/depth_suite/depth_leaf_lvl1.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = NULL;
    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter1);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/**
 * @brief Test incomplete certificate chain with intermediate trusted CA
 */
/* BEGIN_CASE */
void SDV_X509_PARTIAL_CERT_VFY_FUNC_TC001(char *caCertPath, char *interCertPath, char *entityCertPath)
{
    (void) caCertPath;
    HITLS_X509_Cert *entity = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    int32_t ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, entityCertPath, &entity);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = HITLS_X509_CertChainBuild(store, false, entity, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 1); // only device cert in chain

    ret = HITLS_AddCertToStoreTest(interCertPath, store, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND);

    int64_t setFlag = HITLS_X509_VFY_FLAG_PARTIAL_CHAIN;
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &setFlag, sizeof(setFlag));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @brief Test partial certificate chain checks trusted intermediate CA validity time
 */
/* BEGIN_CASE */
void SDV_X509_PARTIAL_CERT_VFY_FUNC_TC006(char *interCertPath, char *entityCertPath)
{
    HITLS_X509_Cert *entity = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, entityCertPath, &entity), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertChainBuild(store, false, entity, &chain), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 1);

    ASSERT_EQ(HITLS_AddCertToStoreTest(interCertPath, store, &ca), HITLS_PKI_SUCCESS);

    int64_t setFlag = HITLS_X509_VFY_FLAG_PARTIAL_CHAIN;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &setFlag, sizeof(setFlag)), 0);

    // 2026-01-01 00:00:00 UTC is valid for the leaf but before the intermediate CA notBefore.
    int64_t timeval = 1767225600;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &timeval, sizeof(timeval)), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_NOTBEFORE_IN_FUTURE);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @brief Test partial certificate chain with trusted root CA
*/
/* BEGIN_CASE */
void SDV_X509_PARTIAL_CERT_VFY_FUNC_TC002(char *caCertPath, char *interCertPath, char *entityCertPath)
{
    HITLS_X509_Cert *entity = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_Cert *interCa = NULL;
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    int32_t ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, entityCertPath, &entity);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = HITLS_X509_CertChainBuild(store, false, entity, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 1); // only device cert in chain

    ret = HITLS_AddCertToStoreTest(interCertPath, store, &interCa);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = HITLS_AddCertToStoreTest(caCertPath, store, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    int64_t setFlag = HITLS_X509_VFY_FLAG_PARTIAL_CHAIN;
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &setFlag, sizeof(setFlag));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    // Even if a complete chain can be built, if PARTIAL_CHAIN open, it will still be a partial chain
    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    HITLS_X509_CertFree(interCa);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_DEPTH_CHAINLEN_FAIL_TC002(void)
{
    TestMemInit();
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter1 = NULL;
    HITLS_X509_Cert *inter2 = NULL;
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/depth_suite/depth_root.pem", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int32_t maxDepth = 3;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_DEPTH,
        &maxDepth, sizeof(maxDepth)), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/depth_suite/depth_inter1.pem", &inter1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/depth_suite/depth_inter2.pem", &inter2), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/depth_suite/depth_leaf_lvl2.pem", &leaf), HITLS_PKI_SUCCESS);

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter2), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_CHAIN_DEPTH_UP_LIMIT);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter2);
    HITLS_X509_CertFree(inter1);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_SIGALG_RSA_ROOT_PASS_TC001(void)
{
    TestMemInit();
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/sigParam/rsa_root.pem", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/sigParam/rsa_leaf.pem", &leaf), HITLS_PKI_SUCCESS);

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_SIGALG_TRUST_ANCHOR_ALG_MISMATCH_FAIL_TC002(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/sigParam/rsa_root.pem", &root), HITLS_PKI_SUCCESS);
    memset(&root->signAlgId, 0, sizeof(root->signAlgId));
    root->signAlgId.algId = BSL_CID_ECDSAWITHSHA256;
    memset(&root->tbs.signAlgId, 0, sizeof(root->tbs.signAlgId));
    root->tbs.signAlgId.algId = BSL_CID_ECDSAWITHSHA256;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/sigParam/rsa_leaf.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_SIGALG_RSA_PSS_PARAM_MISSING_FAIL_TC003(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/sigParam/rsa_pss_root.pem", &root), HITLS_PKI_SUCCESS);
    root->signAlgId.algId = BSL_CID_RSASSAPSS;
    root->signAlgId.rsaPssParam.saltLen = 0;
    root->signAlgId.rsaPssParam.mdId = CRYPT_MD_SHA1;
    root->signAlgId.rsaPssParam.mgfId = CRYPT_MD_SHA1;
    root->tbs.signAlgId.algId = BSL_CID_RSASSAPSS;
    root->tbs.signAlgId.rsaPssParam.saltLen = 0;
    root->tbs.signAlgId.rsaPssParam.mdId = CRYPT_MD_SHA1;
    root->tbs.signAlgId.rsaPssParam.mgfId = CRYPT_MD_SHA1;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/sigParam/rsa_pss_leaf.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_CERT_SIGN_FAIL);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_SIGALG_SM2_USERID_MISMATCH_FAIL_TC004(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/sigParam/sm2_root.pem", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    const char *mismatchId = "sigparam-mismatch-id";
    uint32_t mismatchIdLen = (uint32_t)strlen(mismatchId);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VFY_SM2_USERID,
        (void *)mismatchId, mismatchIdLen), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/sigParam/sm2_leaf.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_CERT_SIGN_FAIL);
    uint8_t *storeSm2UserId = NULL;

EXIT:
#ifdef HITLS_CRYPTO_SM2
    storeSm2UserId = (store != NULL) ? store->verifyParam.sm2UserId.data : NULL;
    if (leaf != NULL && leaf->signAlgId.algId == BSL_CID_SM2DSAWITHSM3 &&
        leaf->signAlgId.sm2UserId.data == storeSm2UserId) {
        /* Detach shared SM2 UserID before the store frees it to avoid double free */
        leaf->signAlgId.sm2UserId.data = NULL;
        leaf->signAlgId.sm2UserId.dataLen = 0;
    }
    if (root != NULL && root->signAlgId.algId == BSL_CID_SM2DSAWITHSM3 &&
        root->signAlgId.sm2UserId.data == storeSm2UserId) {
        root->signAlgId.sm2UserId.data = NULL;
        root->signAlgId.sm2UserId.dataLen = 0;
    }
#endif
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_CHAIN_SUBJECT_ISSUER_MISMATCH_FAIL_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_name_mismatch_root.pem", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *wrongInter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_name_mismatch_wrong_inter.pem", &wrongInter), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_name_mismatch_leaf.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, wrongInter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(wrongInter);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_TRUST_ANCHOR_NOT_FOUND_FAIL_TC002(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *fakeRoot = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_wrong_anchor_fake_root.pem", &fakeRoot), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, fakeRoot,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *root = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_wrong_anchor_root.pem", &root), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *inter = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_wrong_anchor_inter.pem", &inter), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *leaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_wrong_anchor_leaf.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_SELF_SIGNED_CERT_IN_CHAIN);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(fakeRoot);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_VFY_CHAIN_LOOP_DEPTH_FAIL_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    int32_t maxDepth = 4;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_DEPTH,
        &maxDepth, sizeof(maxDepth)), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *loopLeaf = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_cycle_a.pem", &loopLeaf), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *loopIssuer = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_cycle_b.pem", &loopIssuer), HITLS_PKI_SUCCESS);

    HITLS_X509_Cert *loopRoot = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_cycle_a.pem", &loopRoot), HITLS_PKI_SUCCESS);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, loopLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, loopIssuer), HITLS_PKI_SUCCESS);
    /* Reuse the same certificate as both leaf and root to form a->b->a loop */
    ASSERT_EQ(X509_AddCertToChainTest(chain, loopRoot), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_CHAIN_DEPTH_UP_LIMIT);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(loopRoot);
    HITLS_X509_CertFree(loopIssuer);
    HITLS_X509_CertFree(loopLeaf);
}
/* END_CASE */

/**
 * @brief Test partial certificate verification, Although there is a root certificate, it is not in the trusted store
*/
/* BEGIN_CASE */
void SDV_X509_PARTIAL_CERT_VFY_FUNC_TC003(char *caCertPath, char *interCertPath, char *entityCertPath)
{
    HITLS_X509_Cert *entity = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_Cert *interCa = NULL;
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    int32_t ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, entityCertPath, &entity);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = HITLS_X509_CertChainBuild(store, false, entity, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 1); // only device cert in chain

    ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, caCertPath, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    int ref = 0;
    ret = HITLS_X509_CertCtrl(ca, HITLS_X509_REF_UP, &ref, sizeof(int));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = BSL_LIST_AddElement(chain, ca, BSL_LIST_POS_END);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 2); // device cert and ca cert in chain

    ret = HITLS_AddCertToStoreTest(interCertPath, store, &interCa);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_VFY_SELF_SIGNED_CERT_IN_CHAIN);

    int64_t setFlag = HITLS_X509_VFY_FLAG_PARTIAL_CHAIN;
    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &setFlag, sizeof(setFlag));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    HITLS_X509_CertFree(interCa);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @brief Test partial certificate verification, Trusted intermediate certificate comes from trusted directory
*/
/* BEGIN_CASE */
void SDV_X509_PARTIAL_CERT_VFY_FUNC_TC004(void)
{
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);

    // Load the certificate to be verified
    const char *certToVerify = "../testdata/tls/certificate/pem/rsa_sha256_no_ca/client.pem";
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certToVerify, &cert), HITLS_PKI_SUCCESS);

    // Build certificate chain with on-demand CA loading from multiple paths
    ASSERT_EQ(HITLS_X509_CertChainBuild(storeCtx, false, cert, &chain), HITLS_PKI_SUCCESS);
    ASSERT_NE(chain, NULL);

    uint32_t chainLength = BSL_LIST_COUNT(chain);
    ASSERT_TRUE(chainLength == 1);

    // Add additional CA paths
    const char *caPath = "../testdata/tls/certificate/pem/rsa_sha256_no_ca";
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH,
        (void *)caPath, strlen(caPath)), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND);

    int64_t setFlag = HITLS_X509_VFY_FLAG_PARTIAL_CHAIN;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &setFlag, sizeof(setFlag)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), HITLS_PKI_SUCCESS);

    ASSERT_EQ(BSL_SAL_ThreadWriteLock(storeCtx->store->rwLock), BSL_SUCCESS);
    BSL_LIST_DeleteAll(storeCtx->store->caPaths, (BSL_LIST_PFUNC_FREE)BSL_SAL_Free);
    ASSERT_EQ(BSL_SAL_ThreadUnlock(storeCtx->store->rwLock), BSL_SUCCESS);

    // The test has already cached the trust store
    setFlag = HITLS_X509_VFY_FLAG_PARTIAL_CHAIN;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &setFlag, sizeof(setFlag)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND);

    setFlag = HITLS_X509_VFY_FLAG_PARTIAL_CHAIN;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &setFlag, sizeof(setFlag)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), HITLS_PKI_SUCCESS);
EXIT:
    HITLS_X509_StoreCtxFree(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/**
 * @brief Circular certificate chain, triggering infinite loop, but can exit normally
*/
/* BEGIN_CASE */
void SDV_X509_PARTIAL_CERT_VFY_FUNC_TC005(void)
{
    TestMemInit();
    HITLS_X509_Cert *loopLeaf = NULL;
    HITLS_X509_Cert *loopIssuer = NULL;
    HITLS_X509_Cert *loopRoot = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    int32_t maxDepth = 4;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_DEPTH,
        &maxDepth, sizeof(maxDepth)), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_cycle_a.pem", &loopLeaf), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_cycle_b.pem", &loopIssuer), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/certVer/certVer_cycle_a.pem", &loopRoot), HITLS_PKI_SUCCESS);

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, loopLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, loopIssuer), HITLS_PKI_SUCCESS);
    /* Reuse the same certificate as both leaf and root to form a->b->a loop */
    ASSERT_EQ(X509_AddCertToChainTest(chain, loopRoot), HITLS_PKI_SUCCESS);

    int64_t now = (int64_t)time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_X509_ERR_CHAIN_DEPTH_UP_LIMIT);

    // Disable the maximum depth, triggering an infinite loop.
    int32_t (*testCallback)(int32_t, HITLS_X509_StoreCtx*) = X509_STORECTX_VerifyCb3;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB,
        testCallback, sizeof(testCallback)), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(loopRoot);
    HITLS_X509_CertFree(loopIssuer);
    HITLS_X509_CertFree(loopLeaf);
}
/* END_CASE */

/**
 * @brief Test HITLS_X509_CertVerifyByPubKey:
 *        - Use issuer certificate's public key to verify end-entity certificate (success case)
 *        - Use an unrelated certificate's public key to verify the same certificate (fail case)
 */
/* BEGIN_CASE */
void SDV_X509_CERT_VERIFY_BY_PUBKEY_FUNC_TC001(char *CertPath, char *CertPathVerify, char *otherCertPath)
{
    TestMemInit();

    HITLS_X509_Cert *certTest = NULL;
    HITLS_X509_Cert *certVrtify = NULL;
    HITLS_X509_Cert *otherCert = NULL;

    /* Parse end-entity certificate, its issuer certificate, and an unrelated certificate */
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, CertPath, &certTest), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, CertPathVerify, &certVrtify), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, otherCertPath, &otherCert), HITLS_PKI_SUCCESS);

    /* Get public key contexts from issuer certificate and unrelated certificate via CertCtrl */
    CRYPT_EAL_PkeyCtx *issuerPubKey = NULL;
    CRYPT_EAL_PkeyCtx *otherPubKey = NULL;
    ASSERT_EQ(HITLS_X509_CertCtrl(certVrtify, HITLS_X509_GET_PUBKEY, &issuerPubKey, sizeof(CRYPT_EAL_PkeyCtx *)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(otherCert, HITLS_X509_GET_PUBKEY, &otherPubKey, sizeof(CRYPT_EAL_PkeyCtx *)),
        HITLS_PKI_SUCCESS);
    ASSERT_NE(issuerPubKey, NULL);
    ASSERT_NE(otherPubKey, NULL);

    /* Positive case: verify end-entity certificate with issuer's public key */
    ASSERT_EQ(HITLS_X509_CertVerifyByPubKey(certTest, issuerPubKey), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    /* Negative case: verify the same end-entity certificate with an unrelated certificate's public key */
    ASSERT_NE(HITLS_X509_CertVerifyByPubKey(certTest, otherPubKey), HITLS_PKI_SUCCESS);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(issuerPubKey);
    CRYPT_EAL_PkeyFreeCtx(otherPubKey);
    HITLS_X509_CertFree(certTest);
    HITLS_X509_CertFree(certVrtify);
    HITLS_X509_CertFree(otherCert);
}
/* END_CASE */

/**
 * @test   SDV_X509_CA_PATH_WITH_VARIOUS_CHARSET_FUNC_TC001
 * @title  Test X509 chain verification via CA path with various charsets.
 * @brief  1. Verify that parent and child certificates can be matched successfully
 *         when issuerName and AKI fields use different encoding types but identical content.
 *         2. Verify that certificate chain validation succeeds after name normalization
 *         (collapse consecutive spaces and case-insensitive match).
 *         3. Verify that chain validation fails when abnormal input causes encoding
 *         type conversion failure.
 * @expect 1. Certificate chain verification successful.
 *         2. Certificate chain verification successful.
 *         3. Malformed names fail during parsing, or later fail with issuer certificate not found.
 */
/* BEGIN_CASE */
void SDV_X509_CA_PATH_WITH_VARIOUS_CHARSET_FUNC_TC001(char *caPath, char *entityCertPath, int expectedResult)
{
    int32_t ret;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_Cert *entity = NULL;
    HITLS_X509_List *chain = NULL;
    uint64_t flag = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;

    TestMemInit();
    store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)caPath, strlen(caPath));
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, entityCertPath, &entity);
    if (ret != HITLS_PKI_SUCCESS) {
        ASSERT_EQ(ret, expectedResult);
        goto EXIT;
    }
    ret = HITLS_X509_CertChainBuild(store, false, entity, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 1);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)), 0);

    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, expectedResult);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @test   SDV_X509_CERT_VERIFY_WITH_VARIOUS_CHARSET_FUNC_TC001
 * @title  Test X509 chain verification via store with various charsets.
 * @brief  1. Verify that parent and child certificates can be matched successfully
 *         when issuerName and AKI fields use different encoding types but identical content.
 *         2. Verify that certificate chain validation succeeds after name normalization
 *         (collapse consecutive spaces and case-insensitive match).
 * @expect 1. Certificate chain verification successful.
 *         2. Certificate chain verification successful.
 *         3. Malformed names fail during parsing, or later fail with issuer certificate not found.
 */
/* BEGIN_CASE */
void SDV_X509_CERT_VERIFY_WITH_VARIOUS_CHARSET_FUNC_TC001(char *caCertPath, char *entityCertPath, int expectedResult)
{
    int32_t ret;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_Cert *entity = NULL;
    HITLS_X509_List *chain = NULL;
    uint64_t flag = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;

    TestMemInit();
    store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    ret = HITLS_AddCertToStoreTest(caCertPath, store, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 1);

    ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, entityCertPath, &entity);
    if (ret != HITLS_PKI_SUCCESS) {
        ASSERT_EQ(ret, expectedResult);
        goto EXIT;
    }
    ret = HITLS_X509_CertChainBuild(store, false, entity, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 1);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)), 0);
    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, expectedResult);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @test   SDV_X509_CERT_VERIFY_WITH_VARIOUS_CHARSET_FUNC_TC002
 * @title  Test X509 chain verification with intermediate CA using normalization.
 * @brief  Verify that certificate chain validation succeeds after name normalization
 *         (collapse consecutive spaces and case-insensitive match).
 * @expect Certificate chain verification successful.
 */
/* BEGIN_CASE */
void SDV_X509_CERT_VERIFY_WITH_VARIOUS_CHARSET_FUNC_TC002(char *rootCertPath, char *caCertPath, char *entityCertPath)
{
    int32_t ret;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_Cert *entity = NULL;
    HITLS_X509_List *chain = NULL;
    uint64_t flag = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;

    TestMemInit();
    store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    ret = HITLS_AddCertToStoreTest(rootCertPath, store, &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 1);

    ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, caCertPath, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, entityCertPath, &entity);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(chain != NULL);
    ret = X509_AddCertToChainTest(chain, entity);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = X509_AddCertToChainTest(chain, ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    /* 2:include inter CA */
    ASSERT_EQ(BSL_LIST_COUNT(chain), 2);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)), 0);
    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @test   SDV_X509_CRL_VERIFY_WITH_VARIOUS_CHARSET_FUNC_TC001
 * @title  Test X509 chain and CRL verification with various charsets.
 * @brief  1. Verify that certificates and CRL entries can be matched successfully
 *         when issuerName and AKI fields use different encoding types but identical content.
 *         2. Verify that malformed CRL issuer names now fail during parse-time DN UTF-8
 *         canonicalization, while abnormal AKI still leads to no matching CRL.
 * @expect 1. CRL is matched successfully; if the CRL contains the end-entity certificate,
 *            the certificate is treated as revoked, otherwise certificate chain
 *            verification succeeds.
 *         2. Malformed CRL issuer names return the ASN.1 UTF-8 conversion error at parse time,
 *         while malformed AKI still leads to no matching CRL.
 */
/* BEGIN_CASE */
void SDV_X509_CRL_VERIFY_WITH_VARIOUS_CHARSET_FUNC_TC001(char *caCertPath, char *entityCertPath,
    char *crlPath, int expectedResult, int flag)
{
    int32_t ret;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_Cert *entity = NULL;
    HITLS_X509_Crl *crl = NULL;
    HITLS_X509_List *chain = NULL;

    TestMemInit();
    store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);
    store->verifyParam.flags |= flag;
    ret = HITLS_AddCertToStoreTest(caCertPath, store, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_AddCrlToStoreTest(crlPath, store, &crl);
    if (ret != HITLS_PKI_SUCCESS) {
        ASSERT_EQ(ret, expectedResult);
        goto EXIT;
    }
    ASSERT_EQ(BSL_LIST_COUNT(store->store->certs), 1);
    ASSERT_EQ(BSL_LIST_COUNT(store->store->crls), 1);

    ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, entityCertPath, &entity);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_X509_CertChainBuild(store, false, entity, &chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 1);

    store->verifyParam.flags = HITLS_X509_VFY_FLAG_CRL_DEV;
    ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, expectedResult);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    HITLS_X509_CrlFree(crl);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @test   SDV_X509_STORE_CTX_DUP_FUNC_TC001
 * @title  Duplicate store context with configured certs, CRLs, and verify parameters.
 * @brief  1. Parse root/intermediate certificates and root/intermediate CRLs from input parameters.
 *         2. Configure the source store context with CA certificates, CRLs, and verify parameters.
 *         3. Duplicate the configured store context.
 *         4. Verify that duplicated list contents, identity settings, and basic verify parameters
 *            are preserved as expected.
 * @expect 1. All certificates and CRLs are parsed and added successfully.
 *         2. Store context duplication succeeds.
 *         3. The duplicated store retains the expected configuration and shared certificate/CRL objects.
 */
/* BEGIN_CASE */
void SDV_X509_STORE_CTX_DUP_FUNC_TC001(char *rootCertPath, char *intermediateCertPath, char *rootCrlPath,
    char *intermediateCrlPath)
{
    int32_t ret;
    int32_t libCtxMarker = 0;
    HITLS_X509_StoreCtx *storeCtx = NULL;
    HITLS_X509_StoreCtx *dupStore = NULL;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *intermediate = NULL;
    HITLS_X509_Crl *rootCrl = NULL;
    HITLS_X509_Crl *intermediateCrl = NULL;
    HITLS_X509_List *peerChain = NULL;
    const char *attrName = "dup-store-attr";
#ifdef HITLS_PKI_X509_VFY_LOCATION
    const char *path1 = "/tmp/x509-store-path-1";
    const char *path2 = "/tmp/x509-store-path-2";
#endif

    TestMemInit();
    BSL_GLOBAL_Init();
    storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);

    ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, rootCertPath, &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, intermediateCertPath, &intermediate);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_X509_CrlParseFile(BSL_FORMAT_UNKNOWN, rootCrlPath, &rootCrl);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_X509_CrlParseFile(BSL_FORMAT_UNKNOWN, intermediateCrlPath, &intermediateCrl);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, intermediate,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_CRL, rootCrl,
        sizeof(HITLS_X509_Crl)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_CRL, intermediateCrl,
        sizeof(HITLS_X509_Crl)), HITLS_PKI_SUCCESS);

    storeCtx->verifyParam.maxDepth = 7;
    storeCtx->verifyParam.securityBits = 192;
    storeCtx->verifyParam.time = 1712800000;
    storeCtx->verifyParam.flags = HITLS_X509_VFY_FLAG_TIME | HITLS_X509_VFY_FLAG_SECBITS;
    storeCtx->verifyParam.purpose = 3;
    storeCtx->libCtx = (CRYPT_EAL_LibCtx *)(uintptr_t)&libCtxMarker;
    storeCtx->attrName = attrName;

#ifdef HITLS_CRYPTO_SM2
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_VFY_SM2_USERID, "dup-sm2-user-id",
        strlen("dup-sm2-user-id")), HITLS_PKI_SUCCESS);
#endif

#ifdef HITLS_PKI_X509_VFY_IDENTITY
    uint32_t hostFlags = 0x1234;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_HOST_FLAG, &hostFlags,
        sizeof(hostFlags)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_HOST, (void *)"example.com", 0),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_HOST, (void *)"www.example.com", 0),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_HOST, (void *)"127.0.0.1", 0),
        HITLS_PKI_SUCCESS);
    storeCtx->verifyParam.peername = BSL_SAL_Dump("matched.example.com", strlen("matched.example.com") + 1);
    ASSERT_NE(storeCtx->verifyParam.peername, NULL);
#endif

#ifdef HITLS_PKI_X509_VFY_CB
    int32_t errorVal = 0x1234;
    int32_t depthVal = 6;
    int32_t usrDataMarker = 0;

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_ERROR, &errorVal, sizeof(errorVal)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_CUR_DEPTH, &depthVal, sizeof(depthVal)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_VERIFY_CB, HITLS_X509_VerifyCbkMock,
        sizeof(X509_STORECTX_VerifyCb)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_USR_DATA, &usrDataMarker, sizeof(void *)),
        HITLS_PKI_SUCCESS);
    storeCtx->curCert = intermediate;
    peerChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(peerChain, NULL);
    storeCtx->peerCertChain = peerChain;
#endif
    storeCtx->certChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(storeCtx->certChain, NULL);

#ifdef HITLS_PKI_X509_VFY_LOCATION
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)path1, strlen(path1)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)path2, strlen(path2)),
        HITLS_PKI_SUCCESS);
#endif

    dupStore = HITLS_X509_StoreCtxDup(storeCtx);
    ASSERT_NE(dupStore, NULL);
    ASSERT_TRUE(dupStore != storeCtx);

    ASSERT_TRUE(dupStore->store == storeCtx->store);
    ASSERT_TRUE(dupStore->store->crls == storeCtx->store->crls);
    ASSERT_EQ(dupStore->libCtx, storeCtx->libCtx);
    ASSERT_EQ(dupStore->attrName, storeCtx->attrName);
    ASSERT_TRUE(dupStore->certChain == NULL);

    ASSERT_EQ(dupStore->verifyParam.maxDepth, storeCtx->verifyParam.maxDepth);
    ASSERT_EQ(dupStore->verifyParam.securityBits, storeCtx->verifyParam.securityBits);
    ASSERT_EQ(dupStore->verifyParam.time, storeCtx->verifyParam.time);
    ASSERT_EQ(dupStore->verifyParam.flags, storeCtx->verifyParam.flags);
    ASSERT_EQ(dupStore->verifyParam.purpose, storeCtx->verifyParam.purpose);

#ifdef HITLS_PKI_X509_VFY_IDENTITY
    ASSERT_EQ(dupStore->verifyParam.hostflags, storeCtx->verifyParam.hostflags);
    ASSERT_EQ(dupStore->verifyParam.ipLen, storeCtx->verifyParam.ipLen);
    ASSERT_TRUE(dupStore->verifyParam.peername == NULL);
    ASSERT_TRUE(dupStore->verifyParam.ip != NULL);
    ASSERT_TRUE(dupStore->verifyParam.ip != storeCtx->verifyParam.ip);
    ASSERT_TRUE(dupStore->verifyParam.hostnames != NULL);
    ASSERT_TRUE(dupStore->verifyParam.hostnames != storeCtx->verifyParam.hostnames);
    ASSERT_TRUE(memcmp(dupStore->verifyParam.ip, storeCtx->verifyParam.ip, storeCtx->verifyParam.ipLen) == 0);
    ASSERT_EQ(BSL_LIST_COUNT(dupStore->verifyParam.hostnames), BSL_LIST_COUNT(storeCtx->verifyParam.hostnames));
    for (BslListNode *srcNode = BSL_LIST_FirstNode(storeCtx->verifyParam.hostnames),
        *dupNode = BSL_LIST_FirstNode(dupStore->verifyParam.hostnames);
        srcNode != NULL && dupNode != NULL;
        srcNode = BSL_LIST_GetNextNode(storeCtx->verifyParam.hostnames, srcNode),
        dupNode = BSL_LIST_GetNextNode(dupStore->verifyParam.hostnames, dupNode)) {
        ASSERT_TRUE(BSL_LIST_GetData(srcNode) != BSL_LIST_GetData(dupNode));
        ASSERT_TRUE(strcmp((char *)BSL_LIST_GetData(srcNode), (char *)BSL_LIST_GetData(dupNode)) == 0);
    }
#endif

#ifdef HITLS_PKI_X509_VFY_LOCATION
    ASSERT_TRUE(dupStore->store->caPaths == storeCtx->store->caPaths);
#endif

#ifdef HITLS_CRYPTO_SM2
    ASSERT_TRUE(dupStore->verifyParam.sm2UserId.data != NULL);
    ASSERT_TRUE(dupStore->verifyParam.sm2UserId.data != storeCtx->verifyParam.sm2UserId.data);
    ASSERT_EQ(dupStore->verifyParam.sm2UserId.dataLen, storeCtx->verifyParam.sm2UserId.dataLen);
    ASSERT_TRUE(memcmp(dupStore->verifyParam.sm2UserId.data, storeCtx->verifyParam.sm2UserId.data,
        storeCtx->verifyParam.sm2UserId.dataLen) == 0);
#endif

#ifdef HITLS_PKI_X509_VFY_CB
    ASSERT_TRUE(dupStore->verifyCb == storeCtx->verifyCb);
    ASSERT_TRUE(dupStore->usrData == storeCtx->usrData);
    ASSERT_EQ(dupStore->error, 0);
    ASSERT_EQ(dupStore->curDepth, 0);
    ASSERT_TRUE(dupStore->curCert == NULL);
    ASSERT_TRUE(dupStore->peerCertChain == NULL);
#endif

    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_LIST_FreeWithoutData(peerChain);
    HITLS_X509_StoreCtxFree(dupStore);
    HITLS_X509_StoreCtxFree(storeCtx);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(intermediate);
    HITLS_X509_CrlFree(rootCrl);
    HITLS_X509_CrlFree(intermediateCrl);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test   SDV_X509_STORE_CTX_DUP_SHARED_STORE_TC001
 * @title  Duplicate store context keeps shared store stable across duplicate/free.
 * @brief  1. Parse a CA certificate from the input parameter and add it to the source store context.
 *         2. Duplicate the store context successfully and confirm the duplicate shares the same inner Store.
 *         3. Free the duplicate and verify the source store remains intact without reference count corruption.
 * @expect 1. Source store setup succeeds.
 *         2. Store duplication succeeds and reuses the same shared Store object.
 *         3. Releasing the duplicate leaves the original store contents and certificate references unchanged.
 */
/* BEGIN_CASE */
void SDV_X509_STORE_CTX_DUP_SHARED_STORE_TC001(char *rootCertPath)
{
    int32_t ret;
    int32_t refBeforeDup = 0;
    int32_t refAfterDup = 0;
    HITLS_X509_StoreCtx *storeCtx = NULL;
    HITLS_X509_StoreCtx *dupStore = NULL;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *storeCert = NULL;

    TestMemInit();
    BSL_GLOBAL_Init();

    storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);

    ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, rootCertPath, &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(storeCtx->store->certs), 1);

    storeCert = (HITLS_X509_Cert *)BSL_LIST_FirstNodeData(storeCtx->store->certs);
    ASSERT_NE(storeCert, NULL);

    ASSERT_EQ(HITLS_X509_CertCtrl(storeCert, HITLS_X509_REF_UP, &refBeforeDup, sizeof(refBeforeDup)), HITLS_PKI_SUCCESS);
    HITLS_X509_CertFree(storeCert);

    dupStore = HITLS_X509_StoreCtxDup(storeCtx);
    ASSERT_NE(dupStore, NULL);
    ASSERT_TRUE(dupStore->store == storeCtx->store);
    ASSERT_EQ(BSL_LIST_COUNT(storeCtx->store->certs), 1);

    HITLS_X509_StoreCtxFree(dupStore);
    dupStore = NULL;
    ASSERT_EQ(BSL_LIST_COUNT(storeCtx->store->certs), 1);

    ASSERT_EQ(HITLS_X509_CertCtrl(storeCert, HITLS_X509_REF_UP, &refAfterDup, sizeof(refAfterDup)), HITLS_PKI_SUCCESS);
    HITLS_X509_CertFree(storeCert);
    ASSERT_EQ(refAfterDup, refBeforeDup);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_StoreCtxFree(dupStore);
    HITLS_X509_StoreCtxFree(storeCtx);
    HITLS_X509_CertFree(root);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test   SDV_X509_STORE_CTX_DUP_FAIL_CLEANUP_TC001
 * @title  Duplicate store context cleanup on identity list copy failure.
 * @brief  1. Parse a CA certificate from the input parameter and add it to the source store context.
 *         2. Configure identity parameters so StoreCtxDup must copy hostname state after StoreUpRef succeeds.
 *         3. Stub list insertion to fail during hostname list copy and verify duplication rolls back cleanly.
 * @expect 1. Source store setup and identity configuration succeed.
 *         2. Store duplication fails and the shared Store reference count is restored.
 *         3. The source store still contains the original certificate and its reference count is unchanged.
 */
/* BEGIN_CASE */
void SDV_X509_STORE_CTX_DUP_FAIL_CLEANUP_TC001(char *rootCertPath)
{
    int32_t ret;
    int32_t refBeforeDup = 0;
    int32_t refAfterDup = 0;
    uint32_t storeRefBeforeDup = 0;
    HITLS_X509_StoreCtx *storeCtx = NULL;
    HITLS_X509_StoreCtx *dupStore = NULL;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *storeCert = NULL;

#if defined(HITLS_PKI_X509_VFY_IDENTITY)
    TestMemInit();
    BSL_GLOBAL_Init();

    storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);

    ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, rootCertPath, &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_ConfigStoreDupIdentity(storeCtx), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(storeCtx->store->certs), 1);
    ASSERT_TRUE(storeCtx->verifyParam.hostnames != NULL);

    storeCert = (HITLS_X509_Cert *)BSL_LIST_FirstNodeData(storeCtx->store->certs);
    ASSERT_NE(storeCert, NULL);

    ASSERT_EQ(HITLS_X509_CertCtrl(storeCert, HITLS_X509_REF_UP, &refBeforeDup, sizeof(refBeforeDup)), HITLS_PKI_SUCCESS);
    HITLS_X509_CertFree(storeCert);
    storeRefBeforeDup = storeCtx->store->references.count;

    g_storeCtxDupIdentityAddFailCount = 0;
    STUB_REPLACE(BSL_LIST_AddElement, STUB_BSL_LIST_AddElement_StoreDupIdentityFail);
    dupStore = HITLS_X509_StoreCtxDup(storeCtx);
    STUB_RESTORE(BSL_LIST_AddElement);

    ASSERT_EQ(dupStore, NULL);
    ASSERT_EQ(g_storeCtxDupIdentityAddFailCount, 1);
    ASSERT_EQ(storeCtx->store->references.count, storeRefBeforeDup);
    ASSERT_EQ(BSL_LIST_COUNT(storeCtx->store->certs), 1);
    ASSERT_TRUE(TestIsErrStackNotEmpty());
    TestErrClear();

    ASSERT_EQ(HITLS_X509_CertCtrl(storeCert, HITLS_X509_REF_UP, &refAfterDup, sizeof(refAfterDup)), HITLS_PKI_SUCCESS);
    HITLS_X509_CertFree(storeCert);
    ASSERT_EQ(refAfterDup, refBeforeDup);
#else
    (void)rootCertPath;
    SKIP_TEST();
#endif
EXIT:
    STUB_RESTORE(BSL_LIST_AddElement);
    HITLS_X509_StoreCtxFree(dupStore);
    HITLS_X509_StoreCtxFree(storeCtx);
    HITLS_X509_CertFree(root);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test   SDV_X509_STORE_CTX_DUP_ISOLATION_TC001
 * @title  Duplicate store context isolation test.
 * @brief  1. Parse the root certificate and verification target certificate from input parameters.
 *         2. Configure the source store context and duplicate it.
 *         3. Mutate selected settings on the duplicated store and source store independently.
 *         4. Verify that host/path/purpose/depth changes stay isolated while both stores can still
 *            verify the same entity certificate successfully.
 * @expect 1. Source store setup and duplication succeed.
 *         2. Mutations on either store do not leak into the other store.
 *         3. Both stores complete verification successfully with the configured entity certificate.
 */
/* BEGIN_CASE */
void SDV_X509_STORE_CTX_DUP_ISOLATION_TC001(char *rootCertPath, char *entityCertPath)
{
#if defined(HITLS_PKI_X509_VFY_IDENTITY)
    int32_t ret;
    uint32_t sourceChainCount = 0;
    uint32_t dupChainCount = 0;
    HITLS_X509_StoreCtx *storeCtx = NULL;
    HITLS_X509_StoreCtx *dupStore = NULL;
    HITLS_X509_Cert *root = NULL;
#ifdef HITLS_PKI_X509_VFY_LOCATION
    const char *sourcePath = "/tmp/x509-store-src-only";
    const char *dupPath = "/tmp/x509-store-dup-only";
#endif

    TestMemInit();
    BSL_GLOBAL_Init();

    storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, rootCertPath, &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_ConfigStoreDupIdentity(storeCtx), HITLS_PKI_SUCCESS);
    storeCtx->verifyParam.maxDepth = 4;
    storeCtx->verifyParam.purpose = 3;

#ifdef HITLS_PKI_X509_VFY_LOCATION
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)sourcePath, strlen(sourcePath)),
        HITLS_PKI_SUCCESS);
#endif

    dupStore = HITLS_X509_StoreCtxDup(storeCtx);
    ASSERT_NE(dupStore, NULL);
    ASSERT_TRUE(dupStore != storeCtx);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(dupStore, HITLS_X509_STORECTX_ADD_HOST, (void *)"abc.wildcard.com", 0),
        HITLS_PKI_SUCCESS);
    dupStore->verifyParam.maxDepth = 9;
#ifdef HITLS_PKI_X509_VFY_LOCATION
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(dupStore, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)dupPath, strlen(dupPath)),
        HITLS_PKI_SUCCESS);
#endif

    storeCtx->verifyParam.purpose = 5;

    ASSERT_EQ(X509_TestListCount(storeCtx->verifyParam.hostnames), 1);
    ASSERT_EQ(X509_TestListCount(dupStore->verifyParam.hostnames), 2);
    ASSERT_EQ(storeCtx->verifyParam.maxDepth, 4);
    ASSERT_EQ(dupStore->verifyParam.maxDepth, 9);
    ASSERT_EQ(storeCtx->verifyParam.purpose, 5);
    ASSERT_EQ(dupStore->verifyParam.purpose, 3);
#ifdef HITLS_PKI_X509_VFY_LOCATION
    ASSERT_EQ(X509_TestListCount(storeCtx->store->caPaths), 2);
    ASSERT_EQ(X509_TestListCount(dupStore->store->caPaths), 2);
#endif

    ASSERT_EQ(X509_RunStoreDupVerify(storeCtx, entityCertPath, "www.example.com", &sourceChainCount),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_RunStoreDupVerify(dupStore, entityCertPath, "www.example.com", &dupChainCount),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(sourceChainCount, dupChainCount);
    ASSERT_TRUE(sourceChainCount > 0);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_StoreCtxFree(dupStore);
    HITLS_X509_StoreCtxFree(storeCtx);
    HITLS_X509_CertFree(root);
    BSL_GLOBAL_DeInit();
#else
    (void)rootCertPath;
    (void)entityCertPath;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test   SDV_X509_STORE_CTX_DUP_MULTI_THREAD_TC001
 * @title  Multi-threaded store context duplication and verification test.
 * @brief  1. Parse the root certificate and verification target certificate from input parameters.
 *         2. Configure the source store context and establish the expected verification result.
 *         3. Run one clone thread and multiple verification threads concurrently on the same source store.
 *         4. Verify that repeated duplication and verification succeed concurrently without corrupting store state.
 * @expect 1. Source store setup succeeds.
 *         2. Concurrent duplication and verification threads all complete successfully.
 *         3. No unexpected error remains in the error stack.
 */
/* BEGIN_CASE */
void SDV_X509_STORE_CTX_DUP_MULTI_THREAD_TC001(char *rootCertPath, char *entityCertPath)
{
#if defined(HITLS_PKI_X509_VFY_IDENTITY)
    enum {
        STORE_DUP_VERIFY_THREAD_NUM = 4,
        STORE_DUP_THREAD_LOOPS = 80
    };
    int32_t ret;
    uint32_t expectChainCount = 0;
    pthread_t cloneThread = 0;
    pthread_t verifyThreads[STORE_DUP_VERIFY_THREAD_NUM] = {0};
    HITLS_X509_StoreCtx *storeCtx = NULL;
    HITLS_X509_Cert *root = NULL;
    X509StoreDupCloneThreadArg cloneArg = {0};
    X509StoreDupVerifyThreadArg verifyArgs[STORE_DUP_VERIFY_THREAD_NUM];

    TestMemInit();
    BSL_GLOBAL_Init();

    storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, rootCertPath, &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_ConfigStoreDupIdentity(storeCtx), HITLS_PKI_SUCCESS);

    ASSERT_EQ(X509_RunStoreDupVerify(storeCtx, entityCertPath, "www.example.com", &expectChainCount),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(expectChainCount > 0);

    cloneArg.srcStore = storeCtx;
    cloneArg.expectHostCount = X509_TestListCount(storeCtx->verifyParam.hostnames);
    /* Clone thread verifies that StoreCtxDup preserves identity configuration bits as-is. */
    cloneArg.expectHostFlags = storeCtx->verifyParam.hostflags;
    cloneArg.expectIpLen = storeCtx->verifyParam.ipLen;
    cloneArg.expectIpConfigured = (storeCtx->verifyParam.ip != NULL);
    /* peername is not copied by dup; clone-only path should still observe NULL here. */
    cloneArg.expectPeername = NULL;
    cloneArg.loops = STORE_DUP_THREAD_LOOPS;
    cloneArg.result = BSL_INTERNAL_EXCEPTION;

    ASSERT_TRUE(pthread_create(&cloneThread, NULL, (void *)X509StoreDupCloneThread, &cloneArg) == 0);
    for (uint32_t i = 0; i < STORE_DUP_VERIFY_THREAD_NUM; i++) {
        verifyArgs[i].srcStore = storeCtx;
        verifyArgs[i].entityPath = entityCertPath;
        /* Verify threads perform dup + verify, so peername should be recomputed from hostname validation. */
        verifyArgs[i].expectPeername = "www.example.com";
        verifyArgs[i].expectChainCount = expectChainCount;
        verifyArgs[i].loops = STORE_DUP_THREAD_LOOPS;
        verifyArgs[i].result = BSL_INTERNAL_EXCEPTION;
        ASSERT_TRUE(pthread_create(&verifyThreads[i], NULL, (void *)X509StoreDupVerifyThread, &verifyArgs[i]) == 0);
    }

    pthread_join(cloneThread, NULL);
    ASSERT_EQ(cloneArg.result, HITLS_PKI_SUCCESS);
    for (uint32_t i = 0; i < STORE_DUP_VERIFY_THREAD_NUM; i++) {
        pthread_join(verifyThreads[i], NULL);
        ASSERT_EQ(verifyArgs[i].result, HITLS_PKI_SUCCESS);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_StoreCtxFree(storeCtx);
    HITLS_X509_CertFree(root);
    BSL_GLOBAL_DeInit();
#else
    (void)rootCertPath;
    (void)entityCertPath;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test   SDV_X509_STORE_CTX_DUP_URI_SRV_ID_MULTI_THREAD_TC001
 * @title  Multi-threaded store context duplication with URI-ID and SRV-ID verification.
 * @brief  1. Parse the root certificate and verification target certificate from input parameters.
 *         2. Configure URI-ID and SRV-ID verification parameters on the source store context.
 *         3. Let each worker thread duplicate the configured store context and verify the target certificate.
 *         4. Verify that duplicated URI-ID and SRV-ID settings are preserved and verification succeeds.
 * @expect 1. Source store setup succeeds.
 *         2. Every duplicated store context completes URI-ID and SRV-ID verification successfully.
 *         3. No unexpected error remains in the error stack.
 */
/* BEGIN_CASE */
void SDV_X509_STORE_CTX_DUP_URI_SRV_ID_MULTI_THREAD_TC001(char *rootCertPath, char *entityCertPath)
{
#if defined(HITLS_PKI_X509_VFY_IDENTITY)
    enum {
        STORE_DUP_VERIFY_THREAD_NUM = 4,
        STORE_DUP_THREAD_LOOPS = 80
    };
    int32_t ret;
    uint32_t expectChainCount = 0;
    pthread_t cloneThread = 0;
    pthread_t verifyThreads[STORE_DUP_VERIFY_THREAD_NUM] = {0};
    HITLS_X509_StoreCtx *storeCtx = NULL;
    HITLS_X509_Cert *root = NULL;
    X509StoreDupCloneThreadArg cloneArg = {0};
    X509StoreDupVerifyThreadArg verifyArgs[STORE_DUP_VERIFY_THREAD_NUM];

    TestMemInit();
    BSL_GLOBAL_Init();

    storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, rootCertPath, &root);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_ConfigStoreUriSrvIdentity(storeCtx), HITLS_PKI_SUCCESS);

    ASSERT_EQ(X509_RunStoreDupVerify(storeCtx, entityCertPath, NULL, &expectChainCount), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(expectChainCount > 0);

    cloneArg.srcStore = storeCtx;
    cloneArg.expectHostCount = X509_TestListCount(storeCtx->verifyParam.hostnames);
    cloneArg.expectUriCount = X509_TestListCount(storeCtx->verifyParam.uriIds);
    cloneArg.expectSrvCount = X509_TestListCount(storeCtx->verifyParam.srvIds);
    cloneArg.expectHostFlags = storeCtx->verifyParam.hostflags;
    cloneArg.expectIpLen = storeCtx->verifyParam.ipLen;
    cloneArg.expectIpConfigured = (storeCtx->verifyParam.ip != NULL);
    cloneArg.expectPeername = NULL;
    cloneArg.loops = STORE_DUP_THREAD_LOOPS;
    cloneArg.result = BSL_INTERNAL_EXCEPTION;

    ASSERT_TRUE(pthread_create(&cloneThread, NULL, (void *)X509StoreDupCloneThread, &cloneArg) == 0);
    for (uint32_t i = 0; i < STORE_DUP_VERIFY_THREAD_NUM; i++) {
        verifyArgs[i].srcStore = storeCtx;
        verifyArgs[i].entityPath = entityCertPath;
        verifyArgs[i].expectPeername = NULL;
        verifyArgs[i].expectChainCount = expectChainCount;
        verifyArgs[i].loops = STORE_DUP_THREAD_LOOPS;
        verifyArgs[i].result = BSL_INTERNAL_EXCEPTION;
        ASSERT_TRUE(pthread_create(&verifyThreads[i], NULL, (void *)X509StoreDupVerifyThread, &verifyArgs[i]) == 0);
    }

    pthread_join(cloneThread, NULL);
    ASSERT_EQ(cloneArg.result, HITLS_PKI_SUCCESS);
    for (uint32_t i = 0; i < STORE_DUP_VERIFY_THREAD_NUM; i++) {
        pthread_join(verifyThreads[i], NULL);
        ASSERT_EQ(verifyArgs[i].result, HITLS_PKI_SUCCESS);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_StoreCtxFree(storeCtx);
    HITLS_X509_CertFree(root);
    BSL_GLOBAL_DeInit();
#else
    (void)rootCertPath;
    (void)entityCertPath;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test   SDV_X509_CERT_VERIFY_MULTI_THREAD_WITH_VARIOUS_CHARSET_FUNC_TC001
 * @title  Verify shared parsed charset certificates concurrently with store duplication.
 * @brief  1. Parse a CA/entity certificate pair from input parameters whose DN attributes use
 *            different ASN.1 string encodings.
 *         2. Assert parse-time UTF-8 caches are ready on every layer-2 DN node before verification.
 *         3. Reuse the same parsed certificates across multiple threads, and let each thread duplicate
 *            the store context before running CertChainBuild/CertVerify.
 *         4. Verify that cached canonical UTF-8 counts remain stable after concurrent verification.
 * @expect 1. CA and entity certificates are parsed successfully.
 *         2. Certificate chain verification succeeds in every thread.
 *         3. Cached UTF-8 canonical values remain intact after concurrent execution.
 */
/* BEGIN_CASE */
void SDV_X509_CERT_VERIFY_MULTI_THREAD_WITH_VARIOUS_CHARSET_FUNC_TC001(char *caCertPath, char *entityCertPath)
{
#if defined(HITLS_PKI_X509_CRT_PARSE)
    enum {
        STORE_DUP_VERIFY_THREAD_NUM = 4,
        STORE_DUP_THREAD_LOOPS = 80
    };
    int32_t ret;
    int64_t verifyTime = 1768003200; /* 2026-01-10 00:00:00 UTC */
    uint32_t expectChainCount = 0;
    uint32_t expectCaCachedCnt = 0;
    uint32_t expectEntityCachedCnt = 0;
    pthread_t verifyThreads[STORE_DUP_VERIFY_THREAD_NUM] = {0};
    HITLS_X509_StoreCtx *storeCtx = NULL;
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_Cert *entity = NULL;
    X509StoreDupVerifySharedThreadArg verifyArgs[STORE_DUP_VERIFY_THREAD_NUM];

    TestMemInit();
    BSL_GLOBAL_Init();

    storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, caCertPath, &ca);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, entityCertPath, &entity);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, ca,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)),
        HITLS_PKI_SUCCESS);

    /* Confirm the CA subject still carries mixed ASN.1 string encodings before canonical comparison. */
    ASSERT_TRUE(X509_NameListHasValueTag(ca->tbs.subjectName, BSL_ASN1_TAG_PRINTABLESTRING));
    ASSERT_TRUE(X509_NameListHasValueTag(ca->tbs.subjectName, BSL_ASN1_TAG_IA5STRING));
    ASSERT_TRUE(X509_NameListHasValueTag(ca->tbs.subjectName, BSL_ASN1_TAG_TELETEXSTRING));
    ASSERT_TRUE(X509_NameListHasValueTag(ca->tbs.subjectName, BSL_ASN1_TAG_UTF8STRING));
    ASSERT_TRUE(X509_NameListHasValueTag(ca->tbs.subjectName, BSL_ASN1_TAG_BMPSTRING));
    ASSERT_TRUE(X509_NameListHasValueTag(ca->tbs.subjectName, BSL_ASN1_TAG_UNIVERSALSTRING));
    ASSERT_TRUE(X509_NameListHasValueTag(entity->tbs.issuerName, BSL_ASN1_TAG_UTF8STRING));

    /* Parse-time canonical UTF-8 cache should already exist on every layer-2 name node. */
    expectCaCachedCnt = X509_CountLayer2NameNodes(ca->tbs.subjectName);
    expectEntityCachedCnt = X509_CountLayer2NameNodes(entity->tbs.issuerName);
    ASSERT_TRUE(expectCaCachedCnt > 0);
    ASSERT_TRUE(expectEntityCachedCnt > 0);
    ASSERT_EQ(X509_CountCachedUtf8NameNodes(ca->tbs.subjectName), expectCaCachedCnt);
    ASSERT_EQ(X509_CountCachedUtf8NameNodes(entity->tbs.issuerName), expectEntityCachedCnt);
    ASSERT_TRUE(HITLS_X509_CheckIssued(ca, entity));

    /* Establish the expected single-certificate chain result before the threaded stress phase. */
    ASSERT_EQ(X509_RunStoreDupVerifyWithEntity(storeCtx, entity, &expectChainCount), HITLS_PKI_SUCCESS);
    ASSERT_EQ(expectChainCount, 1);

    /* Reuse the same parsed entity across threads; each worker duplicates the store before verify. */
    for (uint32_t i = 0; i < STORE_DUP_VERIFY_THREAD_NUM; i++) {
        verifyArgs[i].srcStore = storeCtx;
        verifyArgs[i].entity = entity;
        verifyArgs[i].expectChainCount = expectChainCount;
        verifyArgs[i].loops = STORE_DUP_THREAD_LOOPS;
        verifyArgs[i].result = BSL_INTERNAL_EXCEPTION;
        ASSERT_TRUE(pthread_create(&verifyThreads[i], NULL, (void *)X509StoreDupVerifySharedThread, &verifyArgs[i]) ==
            0);
    }

    for (uint32_t i = 0; i < STORE_DUP_VERIFY_THREAD_NUM; i++) {
        pthread_join(verifyThreads[i], NULL);
        ASSERT_EQ(verifyArgs[i].result, HITLS_PKI_SUCCESS);
    }
    /* Concurrent verification must not invalidate or rebuild the cached canonical UTF-8 views. */
    ASSERT_EQ(X509_CountCachedUtf8NameNodes(ca->tbs.subjectName), expectCaCachedCnt);
    ASSERT_EQ(X509_CountCachedUtf8NameNodes(entity->tbs.issuerName), expectEntityCachedCnt);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_StoreCtxFree(storeCtx);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(entity);
    BSL_GLOBAL_DeInit();
#else
    (void)caCertPath;
    (void)entityCertPath;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test   SDV_X509_VERIFY_CRL_MULTI_THREAD_FUNC_TC001
 * @title  Verify a certificate chain against CRLs concurrently.
 * @brief  1. Parse a certificate chain and CRL bundle into a shared source context.
 *         2. Duplicate the store context and certificate chain in each worker.
 *         3. Call HITLS_X509_VerifyCrl repeatedly from multiple threads.
 * @expect CRL verification succeeds in every thread without corrupting shared objects.
 */
/* BEGIN_CASE */
void SDV_X509_VERIFY_CRL_MULTI_THREAD_FUNC_TC001(char *certPath, char *crlPath)
{
#if defined(HITLS_PKI_X509_CRL_PARSE)
    enum {
        VERIFY_CRL_THREAD_NUM = 10,
        VERIFY_CRL_THREAD_LOOPS = 80
    };
    int64_t verifyTime = 1780272000; /* 2026-06-01 00:00:00 UTC */
    uint64_t verifyFlags = HITLS_X509_VFY_FLAG_CRL_ALL;
    pthread_t verifyThreads[VERIFY_CRL_THREAD_NUM] = {0};
    HITLS_X509_StoreCtx *storeCtx = NULL;
    HITLS_X509_List *chain = NULL;
    X509VerifyCrlThreadArg verifyArgs[VERIFY_CRL_THREAD_NUM];

    TestMemInit();
    BSL_GLOBAL_Init();

    storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);
    ASSERT_EQ(HITLS_AddBundlePemToChain(&chain, BUNDLE_TYPE_CERT, certPath), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_LoadBundlePemToStoreCrl(storeCtx, crlPath), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &verifyFlags,
        sizeof(verifyFlags)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)),
        HITLS_PKI_SUCCESS);

    for (uint32_t i = 0; i < VERIFY_CRL_THREAD_NUM; i++) {
        verifyArgs[i].srcStore = storeCtx;
        verifyArgs[i].chain = chain;
        verifyArgs[i].loops = VERIFY_CRL_THREAD_LOOPS;
        verifyArgs[i].result = BSL_INTERNAL_EXCEPTION;
        ASSERT_TRUE(pthread_create(&verifyThreads[i], NULL, (void *)X509VerifyCrlThread, &verifyArgs[i]) == 0);
    }

    for (uint32_t i = 0; i < VERIFY_CRL_THREAD_NUM; i++) {
        pthread_join(verifyThreads[i], NULL);
        ASSERT_EQ(verifyArgs[i].result, HITLS_PKI_SUCCESS);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_StoreCtxFree(storeCtx);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    BSL_GLOBAL_DeInit();
#else
    (void)certPath;
    (void)crlPath;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @desc   Combined key security bits and hash algorithm security bits check
 * @scene  Test verification with various signature algorithms and hash combinations
 * @expect Pass or fail based on secbits threshold
 */
/* BEGIN_CASE */
void SDV_X509_SECBITS_COMBINED_TC001(char *endPath, char *interPath, char *rootPath, int secBits, int exp)
{
    TestMemInit();
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    uint64_t flag = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;
    int32_t (*testCallback)(int32_t, HITLS_X509_StoreCtx*) = X509StoreCtrlCbkSuc;

    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_NE(storeCtx, NULL);

    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, endPath, &leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, interPath, &inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, rootPath, &root), HITLS_PKI_SUCCESS);

    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_SECBITS, &secBits, sizeof(secBits)),
        HITLS_PKI_SUCCESS);

    // Disable time check to avoid time-related failures
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)),
        HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), exp);
    if (exp == HITLS_PKI_SUCCESS) {
        ASSERT_TRUE(TestIsErrStackEmpty());
    } else {
        ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_VERIFY_CB, testCallback,
            sizeof(testCallback)), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), HITLS_PKI_SUCCESS);
    }
EXIT:
    HITLS_X509_StoreCtxFree(storeCtx);
    HITLS_X509_CertFree(root);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * @test   SDV_X509_VFY_EXTENSIONS_REQUIRE_V3_TC001
 * @title  Reject v1/v2 certificates carrying extensions during verification.
 * @brief  Non-v3 certificates that carry X.509 extensions must be rejected in the verification phase
 * @expect HITLS_X509_ERR_VFY_EXTENSIONS_REQUIRE_V3 for non-v3-with-extensions certs.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_EXTENSIONS_REQUIRE_V3_TC001(char *leafPath, char *interPath, char *rootPath, int exp)
{
#ifdef HITLS_PKI_X509_VFY_CB
    TestMemInit();
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    int32_t (*testCallback)(int32_t, HITLS_X509_StoreCtx*) = X509StoreCtrlCbkSuc;
    uint64_t flag = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;

    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(storeCtx != NULL && chain != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, leafPath, &leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, rootPath, &root), HITLS_PKI_SUCCESS);

    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    if (strlen(interPath) > 0) {
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, interPath, &inter), HITLS_PKI_SUCCESS);
        ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    }
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)), 0);

    ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), exp);
    if (exp != HITLS_PKI_SUCCESS) {
        ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_VERIFY_CB,
            testCallback, sizeof(testCallback)), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), HITLS_PKI_SUCCESS);
    }
EXIT:
    HITLS_X509_StoreCtxFree(storeCtx);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
#else
    (void)leafPath;
    (void)interPath;
    (void)rootPath;
    (void)exp;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test   SDV_X509_VFY_V1_INTER_CA_TC001
 * @title  v1/v2 non-trust-anchor intermediate CAs must be rejected; v1 trust anchors must be accepted.
 * @brief
 *   TC1: v1 intermediate (no extensions) in chain → HITLS_X509_ERR_VFY_INVALID_CA
 *   TC2: v2 intermediate (no extensions) in chain → HITLS_X509_ERR_VFY_INVALID_CA
 *   TC3: v1 self-signed root (no extensions) as trust anchor → HITLS_PKI_SUCCESS
 * @expect
 *   TC1/TC2: HITLS_X509_ERR_VFY_INVALID_CA
 *   TC3: HITLS_PKI_SUCCESS
 */
/* BEGIN_CASE */
void SDV_X509_VFY_V1_INTER_CA_TC001(char *leafPath, char *interPath, char *rootPath, int exp)
{
#ifdef HITLS_PKI_X509_VFY_CB
    TestMemInit();
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;
    int32_t (*testCallback)(int32_t, HITLS_X509_StoreCtx*) = X509StoreCtrlCbkSuc;
    uint64_t flag = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;

    HITLS_X509_StoreCtx *storeCtx = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(storeCtx != NULL && chain != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, leafPath, &leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, rootPath, &root), HITLS_PKI_SUCCESS);

    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    if (strlen(interPath) > 0) {
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_UNKNOWN, interPath, &inter), HITLS_PKI_SUCCESS);
        ASSERT_EQ(X509_AddCertToChainTest(chain, inter), HITLS_PKI_SUCCESS);
    }
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)), 0);

    ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), exp);
    if (exp != HITLS_PKI_SUCCESS) {
        ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_VERIFY_CB,
            testCallback, sizeof(testCallback)), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_X509_CertVerify(storeCtx, chain), HITLS_PKI_SUCCESS);
    }
EXIT:
    HITLS_X509_StoreCtxFree(storeCtx);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter);
    HITLS_X509_CertFree(root);
#else
    (void)leafPath;
    (void)interPath;
    (void)rootPath;
    (void)exp;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test   SDV_X509_VFY_RSA_PSS_INNER_OUTER_PARAM_MISMATCH_FAIL_TC001
 * @title  Reject a certificate with inconsistent inner and outer RSA-PSS parameters.
 * @brief  Build a chain where the issuer key and tbsCertificate.signature use RSA-PSS SHA256/MGF1-SHA256
 *         with saltLen 20, while Certificate.signatureAlgorithm uses saltLen 32 and the signature value
 *         is generated with saltLen 32.
 * @expect Certificate chain verification fails because tbsCertificate.signature and
 *         Certificate.signatureAlgorithm are inconsistent.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_RSA_PSS_INNER_OUTER_PARAM_MISMATCH_FAIL_TC001(char *rootPath, char *leafPath)
{
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_List *chain = NULL;
    CRYPT_EAL_PkeyCtx *rootPubKey = NULL;

    TestMemInit();

    store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, rootPath, &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(root->tbs.signAlgId.algId, BSL_CID_RSASSAPSS);
    ASSERT_EQ(root->tbs.signAlgId.rsaPssParam.saltLen, 20);
    ASSERT_TRUE(HITLS_X509_CheckIssued(root, root));
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, leafPath, &leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(leaf->tbs.signAlgId.algId, BSL_CID_RSASSAPSS);
    ASSERT_EQ(leaf->signAlgId.algId, BSL_CID_RSASSAPSS);
    ASSERT_EQ(leaf->tbs.signAlgId.rsaPssParam.saltLen, 20);
    ASSERT_EQ(leaf->signAlgId.rsaPssParam.saltLen, 32);
    ASSERT_TRUE(HITLS_X509_CheckIssued(root, leaf));
    ASSERT_EQ(HITLS_X509_CertCtrl(root, HITLS_X509_GET_PUBKEY, &rootPubKey, sizeof(CRYPT_EAL_PkeyCtx *)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerifyByPubKey(leaf, rootPubKey), HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH);
    TestErrClear();

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(root);
    CRYPT_EAL_PkeyFreeCtx(rootPubKey);
}
/* END_CASE */

/**
 * @test   SDV_X509_CERT_VERIFY_BY_PUBKEY_RSA_PSS_KEY_MD_MISMATCH_TC001
 * @title  Direct certificate verification ignores RSA-PSS key digest constraints.
 * @brief  Parse an RSA-PSS certificate, set the issuer public key context to the specified RSA-PSS md/mgf
 *         parameters, and verify that direct public-key verification only uses the certificate signatureAlgorithm.
 * @expect Direct signature verification and certificate public-key verification both return the expected result.
 */
/* BEGIN_CASE */
void SDV_X509_CERT_VERIFY_BY_PUBKEY_RSA_PSS_KEY_MD_MISMATCH_TC001(int format, char *certPath,
    char *issuerCertPath, int pssMdId, int expect)
{
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_Cert *issuer = NULL;
    CRYPT_EAL_PkeyCtx *issuerPubKey = NULL;

    ASSERT_EQ(HITLS_X509_CertParseFile(format, certPath, &cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(format, issuerCertPath, &issuer), HITLS_PKI_SUCCESS);
    ASSERT_EQ(cert->signAlgId.algId, BSL_CID_RSASSAPSS);
    ASSERT_EQ(HITLS_X509_CertCtrl(issuer, HITLS_X509_GET_PUBKEY, &issuerPubKey, sizeof(CRYPT_EAL_PkeyCtx *)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerifyByPubKey(cert, issuerPubKey), HITLS_PKI_SUCCESS);

    CRYPT_MD_AlgId mdId = (CRYPT_MD_AlgId)pssMdId;
    int32_t saltLen = cert->signAlgId.rsaPssParam.saltLen;
    BSL_Param pssParam[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &saltLen, sizeof(saltLen), 0},
        BSL_PARAM_END
    };
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(issuerPubKey, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), CRYPT_SUCCESS);
    ASSERT_EQ(HITLS_X509_CheckSignature(issuerPubKey, cert->tbs.tbsRawData,
        cert->tbs.tbsRawDataLen, &cert->signAlgId, &cert->signature), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerifyByPubKey(cert, issuerPubKey), expect);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(issuerPubKey);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(issuer);
}
/* END_CASE */

/**
 * @test   SDV_X509_VFY_CRL_RSA_PSS_INNER_OUTER_PARAM_MISMATCH_FAIL_TC001
 * @title  Reject a CRL whose inner and outer signatureAlgorithm differ.
 * @brief  The CRL inner RSA-PSS saltLen is 20, while the outer RSA-PSS saltLen is 32.
 *         The signature is valid with the outer parameters, so only the consistency check should reject it.
 * @expect Certificate chain verification fails with HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CRL_RSA_PSS_INNER_OUTER_PARAM_MISMATCH_FAIL_TC001(char *rootPath, char *leafPath,
    char *crlPath)
{
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_Crl *crl = NULL;
    HITLS_X509_List *chain = NULL;

    TestMemInit();

    store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, rootPath, &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(root->tbs.signAlgId.algId, BSL_CID_SHA256WITHRSAENCRYPTION);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, leafPath, &leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(leaf->tbs.signAlgId.algId, BSL_CID_SHA256WITHRSAENCRYPTION);
    ASSERT_TRUE(HITLS_X509_CheckIssued(root, leaf));

    ASSERT_EQ(HITLS_X509_CrlParseFile(BSL_FORMAT_PEM, crlPath, &crl), HITLS_PKI_SUCCESS);
    ASSERT_EQ(crl->tbs.signAlgId.algId, BSL_CID_RSASSAPSS);
    ASSERT_EQ(crl->tbs.signAlgId.rsaPssParam.mdId, CRYPT_MD_SHA256);
    ASSERT_EQ(crl->tbs.signAlgId.rsaPssParam.mgfId, CRYPT_MD_SHA256);
    ASSERT_EQ(crl->tbs.signAlgId.rsaPssParam.saltLen, 20);
    ASSERT_EQ(crl->signAlgId.algId, BSL_CID_RSASSAPSS);
    ASSERT_EQ(crl->signAlgId.rsaPssParam.mdId, CRYPT_MD_SHA256);
    ASSERT_EQ(crl->signAlgId.rsaPssParam.mgfId, CRYPT_MD_SHA256);
    ASSERT_EQ(crl->signAlgId.rsaPssParam.saltLen, 32);
    ASSERT_EQ(HITLS_X509_CheckSignature(root->tbs.ealPubKey, crl->tbs.tbsRawData,
        crl->tbs.tbsRawDataLen, &crl->signAlgId, &crl->signature), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crl,
        sizeof(HITLS_X509_Crl)), HITLS_PKI_SUCCESS);

    store->verifyParam.flags = HITLS_X509_VFY_FLAG_CRL_DEV | HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CrlFree(crl);
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/**
 * @test   SDV_X509_VFY_CRL_RSA_PSS_ISSUER_PARAM_MISMATCH_FAIL_TC001
 * @title  Reject a CRL whose signatureAlgorithm violates issuer RSA-PSS key constraints.
 * @brief  The issuer key is constrained to SHA256/MGF1-SHA256, but the CRL is signed with
 *         SHA384/MGF1-SHA384. The signature is valid, so only the issuer key check should reject it.
 * @expect Certificate chain verification fails with HITLS_X509_ERR_MD_NOT_MATCH.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_CRL_RSA_PSS_ISSUER_PARAM_MISMATCH_FAIL_TC001(char *rootPath, char *leafPath, char *crlPath)
{
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_Crl *crl = NULL;
    HITLS_X509_List *chain = NULL;

    TestMemInit();

    store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, rootPath, &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(root->tbs.signAlgId.algId, BSL_CID_RSASSAPSS);
    ASSERT_EQ(root->tbs.signAlgId.rsaPssParam.mdId, CRYPT_MD_SHA256);
    ASSERT_EQ(root->tbs.signAlgId.rsaPssParam.mgfId, CRYPT_MD_SHA256);
    ASSERT_EQ(root->tbs.signAlgId.rsaPssParam.saltLen, 32);
    ASSERT_TRUE(HITLS_X509_CheckIssued(root, root));
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, leafPath, &leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(leaf->tbs.signAlgId.algId, BSL_CID_RSASSAPSS);
    ASSERT_EQ(leaf->tbs.signAlgId.rsaPssParam.mdId, CRYPT_MD_SHA256);
    ASSERT_EQ(leaf->tbs.signAlgId.rsaPssParam.mgfId, CRYPT_MD_SHA256);
    ASSERT_EQ(leaf->tbs.signAlgId.rsaPssParam.saltLen, 32);
    ASSERT_TRUE(HITLS_X509_CheckIssued(root, leaf));

    ASSERT_EQ(HITLS_X509_CrlParseFile(BSL_FORMAT_PEM, crlPath, &crl), HITLS_PKI_SUCCESS);
    ASSERT_EQ(crl->tbs.signAlgId.algId, BSL_CID_RSASSAPSS);
    ASSERT_EQ(crl->tbs.signAlgId.rsaPssParam.mdId, CRYPT_MD_SHA384);
    ASSERT_EQ(crl->tbs.signAlgId.rsaPssParam.mgfId, CRYPT_MD_SHA384);
    ASSERT_EQ(crl->tbs.signAlgId.rsaPssParam.saltLen, 32);
    ASSERT_EQ(crl->signAlgId.algId, BSL_CID_RSASSAPSS);
    ASSERT_EQ(crl->signAlgId.rsaPssParam.mdId, CRYPT_MD_SHA384);
    ASSERT_EQ(crl->signAlgId.rsaPssParam.mgfId, CRYPT_MD_SHA384);
    ASSERT_EQ(crl->signAlgId.rsaPssParam.saltLen, 32);
    ASSERT_EQ(HITLS_X509_CheckSignature(root->tbs.ealPubKey, crl->tbs.tbsRawData,
        crl->tbs.tbsRawDataLen, &crl->signAlgId, &crl->signature), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crl,
        sizeof(HITLS_X509_Crl)), HITLS_PKI_SUCCESS);

    store->verifyParam.flags = HITLS_X509_VFY_FLAG_CRL_DEV | HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_MD_NOT_MATCH);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CrlFree(crl);
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/**
 * [trust] Root (self signed, pathLen=1)
 * [trust] └─ ca1_a (pathLen=0)
 * [peer ]     └─ ca1_b (self issued, pathLen=0)
 * [peer ]         └─ ee_ca1                      √
 *
 * chain: EE1 -> ca1_b(SI,pL=0) -> ca1_a(pL=0) -> Root(pL=1)
 * verify: SI not terminate, SI not counted in pathLen, expect PASS
 */
/* BEGIN_CASE */
void SDV_X509_VFY_SELF_ISSUED_KEYROLLOVER_TC001(void)
{
    TestMemInit();

    int64_t flag = HITLS_X509_VFY_FLAG_TIME;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *ca1A = NULL;
    HITLS_X509_Cert *ca1B = NULL;
    HITLS_X509_Cert *ee = NULL;

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *peerChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(peerChain != NULL && store != NULL);

    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/root_pathlen_1.der", store, &root), 0);
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/ca1_a_pathlen_0.der", store, &ca1A), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/keyrollover/ee_ca1.der", &ee), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/keyrollover/ca1_b_pathlen_0.der", &ca1B), HITLS_PKI_SUCCESS);

    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ee), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ca1B), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flag, sizeof(flag)), 0);

    ASSERT_EQ(HITLS_X509_CertVerify(store, peerChain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca1A);
    HITLS_X509_CertFree(ca1B);
    HITLS_X509_CertFree(ee);
    BSL_LIST_FREE(peerChain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * [trust] Root (self signed, pathLen=1)
 * [trust] └─ ca1_a (pathLen=0)
 * [trust]     └─ ca1_b (self issued, pathLen=0)
 * [peer ]         └─ ee_ca1                      √
 *
 * chain: EE1 -> ca1_b(SI,pL=0,trust) terminate
 * verify: SI CA as trust anchor, expect PASS
 */
/* BEGIN_CASE */
void SDV_X509_VFY_SELF_ISSUED_KEYROLLOVER_TC002(void)
{
    TestMemInit();

    int64_t flag = HITLS_X509_VFY_FLAG_TIME;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *ca1B = NULL;
    HITLS_X509_Cert *ee = NULL;

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *peerChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(peerChain != NULL && store != NULL);


    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/root_pathlen_1.der", store, &root), 0);
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/ca1_b_pathlen_0.der", store, &ca1B), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/keyrollover/ee_ca1.der", &ee), 0);

    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ee), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flag, sizeof(flag)), 0);
    flag = HITLS_X509_VFY_FLAG_PARTIAL_CHAIN;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)), 0);

    ASSERT_EQ(HITLS_X509_CertVerify(store, peerChain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flag, sizeof(flag)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, peerChain), HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca1B);
    HITLS_X509_CertFree(ee);
    BSL_LIST_FREE(peerChain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * [trust] Root (self signed, pathLen=1)
 * [trust] └─ ca1_a (pathLen=0)
 * [trust]     └─ ca1_b (self issued, pathLen=0)
 * [peer ]         └─ ee_ca1                      √
 *
 * chain: EE1 -> ca1_b(SI,pL=0,AKID match) -> ca1_a(pL=0) -> Root(pL=1)
 * verify: SI not terminate, SI not counted in pathLen, expect PASS
 */
/* BEGIN_CASE */
void SDV_X509_VFY_SELF_ISSUED_KEYROLLOVER_TC003(void)
{
    TestMemInit();

    int64_t flag = HITLS_X509_VFY_FLAG_TIME;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *ca1A = NULL;
    HITLS_X509_Cert *ca1B = NULL;
    HITLS_X509_Cert *ee = NULL;
    HITLS_X509_List *peerChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(peerChain != NULL && store != NULL);

    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/root_pathlen_1.der", store, &root), 0);
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/ca1_a_pathlen_0.der", store, &ca1A), 0);
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/ca1_b_pathlen_0.der", store, &ca1B), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/keyrollover/ee_ca1.der", &ee), 0);

    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ee), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flag, sizeof(flag)), 0);

    ASSERT_EQ(HITLS_X509_CertVerify(store, peerChain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca1A);
    HITLS_X509_CertFree(ca1B);
    HITLS_X509_CertFree(ee);
    BSL_LIST_FREE(peerChain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * [trust] Root (self signed, pathLen=1)
 * [peer ] └─ ca1_a (pathLen=0)
 * [peer ]     └─ ca1_b (self issued, pathLen=0)
 * [peer ]         └─ ee_ca1                      √
 *
 * chain: EE1 -> ca1_b(SI,pL=0) -> ca1_a(pL=0) -> Root(pL=1)
 * verify: full chain in peer, SI not terminate, expect PASS
 */
/* BEGIN_CASE */
void SDV_X509_VFY_SELF_ISSUED_KEYROLLOVER_TC004(void)
{
    TestMemInit();

    int64_t flag = HITLS_X509_VFY_FLAG_TIME;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *ca1A = NULL;
    HITLS_X509_Cert *ca1B = NULL;
    HITLS_X509_Cert *ee = NULL;
    HITLS_X509_List *peerChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(peerChain != NULL && store != NULL);

    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/root_pathlen_1.der", store, &root), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/keyrollover/ee_ca1.der", &ee), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/keyrollover/ca1_b_pathlen_0.der", &ca1B), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/keyrollover/ca1_a_pathlen_0.der", &ca1A), HITLS_PKI_SUCCESS);

    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ee), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ca1B), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ca1A), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flag, sizeof(flag)), 0);

    ASSERT_EQ(HITLS_X509_CertVerify(store, peerChain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca1A);
    HITLS_X509_CertFree(ca1B);
    HITLS_X509_CertFree(ee);
    BSL_LIST_FREE(peerChain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * [trust] ca1_b_noaki (self issued, NO AKID, signed by ca1_a)
 * [peer ] └─ ee_ca1_noaki                               √
 *
 * Verify a self-issued trust anchor that is not self-signed only succeeds with PARTIAL_CHAIN.
 * Without PARTIAL_CHAIN, verification reaches the trust anchor's own invalid signature and fails.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_SELF_ISSUED_KEYROLLOVER_TC005(void)
{
    TestMemInit();

    int64_t flag = HITLS_X509_VFY_FLAG_TIME;
    HITLS_X509_Cert *ca1BnoAki = NULL;
    HITLS_X509_Cert *ee = NULL;

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *peerChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(peerChain != NULL && store != NULL);

    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/ca1_b_noaki.der", store, &ca1BnoAki), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/keyrollover/ee_ca1_noaki.der", &ee), 0);

    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ee), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flag, sizeof(flag)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, peerChain), HITLS_X509_ERR_VFY_CERT_SIGN_FAIL);
    TestErrClear();

    flag = HITLS_X509_VFY_FLAG_PARTIAL_CHAIN;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)), 0);

    ASSERT_EQ(HITLS_X509_CertVerify(store, peerChain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(ca1BnoAki);
    HITLS_X509_CertFree(ee);
    BSL_LIST_FREE(peerChain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * [trust] Root (self signed, pathLen=1)
 * [trust] └─ ca1_a (pathLen=0)
 * [peer ]     └─ ca1_b (self issued, pathLen=0)
 * [peer ]         └─ ca2_c                      ×
 * [peer ]             └─ ee_ca2
 *
 * chain: EE2 -> ca2_c(non-SI) -> ca1_b(SI,pL=0) -> ca1_a(pL=0) -> Root(pL=1)
 * verify: ca1_b pL=0 tightened, ca2_c non-SI exceeds, expect FAIL
 */
/* BEGIN_CASE */
void SDV_X509_VFY_SELF_ISSUED_PATHLEN_TC001(void)
{
    TestMemInit();

    int64_t flag = HITLS_X509_VFY_FLAG_TIME;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *ca1A = NULL;
    HITLS_X509_Cert *ca1B = NULL;
    HITLS_X509_Cert *ca2C = NULL;
    HITLS_X509_Cert *ee = NULL;
    HITLS_X509_List *peerChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(peerChain != NULL && store != NULL);

    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/root_pathlen_1.der", store, &root), 0);
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/ca1_a_pathlen_0.der", store, &ca1A), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/keyrollover/ee_ca2.der", &ee), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/keyrollover/ca2_c.der", &ca2C), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/keyrollover/ca1_b_pathlen_0.der", &ca1B), HITLS_PKI_SUCCESS);

    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ee), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ca2C), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ca1B), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flag, sizeof(flag)), 0);

    ASSERT_EQ(HITLS_X509_CertVerify(store, peerChain), HITLS_X509_ERR_VFY_PATHLEN_EXCEEDED);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca1A);
    HITLS_X509_CertFree(ca1B);
    HITLS_X509_CertFree(ca2C);
    HITLS_X509_CertFree(ee);
    BSL_LIST_FREE(peerChain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * [trust] Root (self signed, pathLen=1)
 * [trust] └─ ca1_a (pathLen=0)
 * [trust]     └─ ca1_b (self issued, pathLen=0)
 * [peer ]         └─ ca2_c                      ×
 * [peer ]             └─ ee_ca2
 *
 * chain: EE2 -> ca2_c(non-SI) -> ca1_b(SI,pL=0,trust) terminate
 * verify: ca1_b pL=0 tightened, ca2_c non-SI exceeds, expect FAIL
 */
/* BEGIN_CASE */
void SDV_X509_VFY_SELF_ISSUED_PATHLEN_TC002(void)
{
    TestMemInit();

    int64_t flag = HITLS_X509_VFY_FLAG_TIME;
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *ca1B = NULL;
    HITLS_X509_Cert *ca2C = NULL;
    HITLS_X509_Cert *ee = NULL;
    HITLS_X509_List *peerChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(peerChain != NULL && store != NULL);

    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/root_pathlen_1.der", store, &root), 0);
    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/ca1_b_pathlen_0.der", store, &ca1B), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/keyrollover/ee_ca2.der", &ee), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/keyrollover/ca2_c.der", &ca2C), 0);

    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ee), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ca2C), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flag, sizeof(flag)), 0);
    flag = HITLS_X509_VFY_FLAG_PARTIAL_CHAIN;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)), 0);

    ASSERT_EQ(HITLS_X509_CertVerify(store, peerChain), HITLS_X509_ERR_VFY_PATHLEN_EXCEEDED);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(ca1B);
    HITLS_X509_CertFree(ca2C);
    HITLS_X509_CertFree(ee);
    BSL_LIST_FREE(peerChain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * [trust] ca1_b_noaki (self issued, NO AKID, signed by ca1_a)
 * [peer ] └─ ee_ca1_noaki                               √
 *
 * Verify a self-issued trust anchor that is not self-signed only succeeds with PARTIAL_CHAIN.
 * Without PARTIAL_CHAIN, verification reaches the trust anchor's own invalid signature and fails.
 */
/* BEGIN_CASE */
void SDV_X509_VFY_SELF_ISSUED_KEYROLLOVER_TC006(void)
{
    TestMemInit();

    int64_t flag = HITLS_X509_VFY_FLAG_TIME;
    HITLS_X509_Cert *ca1BnoAki = NULL;
    HITLS_X509_Cert *ee = NULL;

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *peerChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(peerChain != NULL && store != NULL);

    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/ca1_b_noaki.der", store, &ca1BnoAki), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/chain/keyrollover/ee_ca1_noaki.der", &ee), 0);

    ASSERT_EQ(X509_AddCertToChainTest(peerChain, ee), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flag, sizeof(flag)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, peerChain), HITLS_X509_ERR_VFY_CERT_SIGN_FAIL);
    TestErrClear();

    flag = HITLS_X509_VFY_FLAG_PARTIAL_CHAIN;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flag, sizeof(flag)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, peerChain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(ca1BnoAki);
    HITLS_X509_CertFree(ee);
    BSL_LIST_FREE(peerChain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * [trust] 3_root (self signed, subject=="Issue2 CA", SKI=root_key)
 * [peer ] 3_rollover (self issued, subject==issuer=="Issue2 CA", no AKI, SKI=rollover_key, signed by root)
 * [peer ]   └─ 3_ee (AKI → rollover_key)            √
 *
 * chain: 3_ee -> 3_rollover(SI,noAKI,peer) -> 3_root(trust)
 * verify: peer chain issuer lookup skips self (rollover != own issuer), expect PASS
 */
/* BEGIN_CASE */
void SDV_X509_VFY_SELF_ISSUED_PEER_ISSUER_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *rollover = NULL;
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_List *peerChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(peerChain != NULL);

    ASSERT_EQ(HITLS_AddCertToStoreTest("../testdata/cert/chain/keyrollover/3_root.der",
        store, &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/keyrollover/3_rollover_noaki.der", &rollover), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/keyrollover/3_ee.der", &leaf), HITLS_PKI_SUCCESS);

    ASSERT_EQ(X509_AddCertToChainTest(peerChain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(peerChain, rollover), HITLS_PKI_SUCCESS);

    int64_t clrFlag = (int64_t)HITLS_X509_VFY_FLAG_CRL_ALL;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrFlag, sizeof(clrFlag)),
        HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, peerChain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(rollover);
    HITLS_X509_CertFree(leaf);
    BSL_LIST_FREE(peerChain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * [trust] 4_root (self signed, pathLen=1)
 * [trust]   └─ 4_inter (non-SI, pathLen=5)
 * [peer ]       └─ 4_ee                             √
 *
 * chain: 4_ee -> 4_inter(non-SI,pL=5) -> 4_root(pL=1)
 * verify: subordinate CA cannot increase pathLen beyond parent, min(0,5)=0, expect PASS
 */
/* BEGIN_CASE */
void SDV_X509_VFY_PATHLEN_NO_INCREASE_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_NewStoreCtxMock();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    HITLS_X509_Cert *leaf = NULL;

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/keyrollover/4_root_pathlen1.der", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/keyrollover/4_inter_pathlen5.der", &inter), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/keyrollover/4_ee.der", &leaf), HITLS_PKI_SUCCESS);

    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(chain, leaf,  BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, inter, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, root,  BSL_LIST_POS_END), BSL_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        root, sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);

    int64_t clr = (int64_t)HITLS_X509_VFY_FLAG_CRL_ALL;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clr, sizeof(clr)),
        HITLS_PKI_SUCCESS);
    int64_t clrSec = (int64_t)HITLS_X509_VFY_FLAG_SECBITS;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &clrSec, sizeof(clrSec)),
        HITLS_PKI_SUCCESS);

    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    int32_t ret = HITLS_X509_CertVerify(store, chain);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);

EXIT:
    HITLS_X509_FreeStoreCtxMock(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/**
 * [trust] pathlen_root_pl1 (pathLen=1)
 * [peer ]   └─ pathlen_inter_lvl1 (force pathLen=5)
 * [peer ]       └─ pathlen_inter_lvl2
 * [peer ]           └─ pathlen_leaf_pl_exceed       ×
 *
 * chain: leaf -> inter2 -> inter1(non-SI,pL=5) -> root(pL=1)
 * verify: inter1's larger pathLen cannot relax root's remaining limit, expect FAIL
 */
/* BEGIN_CASE */
void SDV_X509_VFY_PATHLEN_NO_INCREASE_FAIL_TC002(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);

    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter1 = NULL;
    HITLS_X509_Cert *inter2 = NULL;
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_List *chain = NULL;

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_root_pl1.pem", &root), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_inter_lvl1.pem", &inter1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_inter_lvl2.pem", &inter2), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/chain/bcExt/pathlen_leaf_pl_exceed.pem", &leaf), HITLS_PKI_SUCCESS);

    HITLS_X509_CertExt *interExt = (HITLS_X509_CertExt *)inter1->tbs.ext.extData;
    ASSERT_TRUE(interExt != NULL);
    interExt->maxPathLen = 5;

    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(chain, NULL);
    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter2), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, inter1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, root), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, sizeof(HITLS_X509_Cert)), 0);

    int64_t now = time(NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &now, sizeof(now)), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_PATHLEN_EXCEEDED);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    if (chain != NULL) {
        BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    }
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(inter2);
    HITLS_X509_CertFree(inter1);
    HITLS_X509_CertFree(root);
}
/* END_CASE */

/**
 * The peer CA is self-issued and its signature verifies with the inner
 * tbsCertificate.signature algorithm, but the outer signatureAlgorithm differs.
 *
 * verify: public CertVerify must not treat it as a self-signed chain terminator.
 */
/* BEGIN_CASE */
void SDV_X509_BUILD_CHAIN_SELF_SIGNED_SIGALG_MISMATCH_TC001(void)
{
    TestMemInit();

    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_Cert *ca = NULL;
    ASSERT_TRUE(store != NULL && chain != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/keyrollover/2_ee.der", &leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
        "../testdata/cert/chain/keyrollover/2_selfica_pathlen0.der", &ca), HITLS_PKI_SUCCESS);

    /*
     * Keep the inner tbsCertificate.signature as sha256WithRSA so the legacy
     * chain terminator check would accept the signature, but make the outer
     * certificate signatureAlgorithm inconsistent.
     */
    ca->signAlgId.algId = BSL_CID_SHA384WITHRSAENCRYPTION;

    ASSERT_EQ(X509_AddCertToChainTest(chain, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(X509_AddCertToChainTest(chain, ca), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_SELF_ISSUED_CERT_IN_CHAIN);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 2);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(ca);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */
