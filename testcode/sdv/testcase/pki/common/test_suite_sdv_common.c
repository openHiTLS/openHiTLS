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
#include "bsl_sal.h"
#include "bsl_err.h"
#include "bsl_errno.h"
#include "stub_utils.h"
#include "hitls_error.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_utils.h"
#include "hitls_pki_errno.h"
#include "hitls_x509_verify.h"
#include "bsl_types.h"
#include "bsl_log.h"
#include "hitls_cert_local.h"
#include "hitls_crl_local.h"
#include "bsl_init.h"
#include "bsl_obj_internal.h"
#include "bsl_uio.h"
#include "crypt_errno.h"
#include "crypt_eal_codecs.h"
#include "crypt_eal_rand.h"
#include "hitls_x509_local.h"
#include "hitls_print_local.h"
#include "bsl_params.h"
#include "crypt_params_key.h"
#include "crypt_algid.h"
#include "crypt_eal_pkey.h"
#define MAX_BUFF_SIZE 4096
#define PATH_MAX_LEN 4096
#define PWD_MAX_LEN 4096

STUB_DEFINE_RET3(int, memcmp, const void *, const void *, size_t);

static uint32_t g_zeroLenMemcmpCalls = 0;

static int StubMemcmp(const void *left, const void *right, size_t len)
{
    (void)left;
    (void)right;
    if (len == 0) {
        g_zeroLenMemcmpCalls++;
    }
    return 0;
}

/* END_HEADER */

/* BEGIN_CASE */
void SDV_X509_EXT_ClearSanPublic_TC001(char *certPath)
{
#if defined(HITLS_PKI_X509_CRT_PARSE)
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_ExtSan san = {0};

    HITLS_X509_ClearSubjectAltName(NULL);
    HITLS_X509_ClearSubjectAltName(&san);
    ASSERT_EQ(san.names, NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, certPath, &cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_SAN, &san, sizeof(san)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(BSL_LIST_COUNT(san.names) > 0);

    HITLS_X509_ClearSubjectAltName(&san);
    ASSERT_EQ(san.names, NULL);
    HITLS_X509_ClearSubjectAltName(&san);
    ASSERT_EQ(san.names, NULL);

    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_ClearSubjectAltName(&san);
    HITLS_X509_CertFree(cert);
#else
    (void)certPath;
    SKIP_TEST();
#endif
    return;
}
/* END_CASE */

/* ============================================================================
 * Stub Definitions
 * ============================================================================ */
STUB_DEFINE_RET1(void *, BSL_SAL_Malloc, uint32_t);
STUB_DEFINE_RET3(int32_t, BSL_LIST_AddElement, BslList *, void *, BslListPosition);
STUB_DEFINE_RET5(int32_t, BSL_ASN1_EncodeTemplate, BSL_ASN1_Template *, BSL_ASN1_Buffer *, uint32_t, uint8_t **, uint32_t *);

typedef struct {
    HITLS_X509_Cert *cert;
    const char *expectDn;
    int32_t result;
} X509DnThreadArg;

typedef struct {
    HITLS_X509_Cert *cert;
    int32_t ctrlCmd;
    const char *expectDn;
    uint32_t expectLen;
    int32_t result;
} X509DnCtrlThreadArg;

typedef struct {
    BslList *nameList;
    const uint8_t *expectDer;
    uint32_t expectLen;
    BslListNode *expectCurr;
    int32_t result;
} X509CanonNameThreadArg;

typedef struct {
    BslList *nameListA;
    BslList *nameListB;
    BslListNode *expectCurrA;
    BslListNode *expectCurrB;
    int32_t result;
} X509CmpNameThreadArg;

static void FreeListData(void *data)
{
    (void)data;
    return;
}

static void FreeSanListData(void *data)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    HITLS_X509_GeneralName *name = (HITLS_X509_GeneralName *)data;
    if (name->type == HITLS_X509_GN_DNNAME) {
        HITLS_X509_DnListFree((BslList *)name->value.data);
    }
}

static int32_t STUB_BSL_LIST_AddElement(BslList *pList, void *pData, BslListPosition enPosition)
{
    (void)pList;
    (void)pData;
    (void)enPosition;
    return BSL_LIST_FULL;
}

static int32_t STUB_BSL_ASN1_EncodeTemplate(BSL_ASN1_Template *templ, BSL_ASN1_Buffer *asnArr, uint32_t arrNum,
    uint8_t **encode, uint32_t *encLen)
{
    (void)templ;
    (void)asnArr;
    (void)arrNum;
    (void)encode;
    (void)encLen;
    return BSL_ASN1_FAIL;
}

static int32_t TestSignCb(int32_t mdId, CRYPT_EAL_PkeyCtx *prvKey, HITLS_X509_Asn1AlgId *signAlgId, void *obj)
{
    (void)signAlgId;
    uint32_t signLen = CRYPT_EAL_PkeyGetSignLen(prvKey);
    uint8_t *sign = (uint8_t *)BSL_SAL_Malloc(signLen);
    if (sign == NULL) {
        return BSL_MALLOC_FAIL;
    }
    uint8_t *data = (uint8_t *)obj;
    int32_t ret = CRYPT_EAL_PkeySign(prvKey, mdId, data, 1, sign, &signLen);
    BSL_SAL_Free(sign);
    return ret;
}

typedef struct {
    uint8_t message;
    uint8_t *signature;
    uint32_t signatureLen;
    int32_t signAlgId;
} X509PqcSignResult;

static int32_t TestPqcSignCb(int32_t mdId, CRYPT_EAL_PkeyCtx *prvKey, HITLS_X509_Asn1AlgId *signAlgId, void *obj)
{
    X509PqcSignResult *result = (X509PqcSignResult *)obj;
    result->signatureLen = CRYPT_EAL_PkeyGetSignLen(prvKey);
    result->signature = BSL_SAL_Malloc(result->signatureLen);
    if (result->signature == NULL) {
        return BSL_MALLOC_FAIL;
    }
    result->signAlgId = signAlgId->algId;
    int32_t ret = CRYPT_EAL_PkeySign(prvKey, mdId, &result->message, sizeof(result->message), result->signature,
        &result->signatureLen);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_FREE(result->signature);
        result->signatureLen = 0;
    }
    return ret;
}

static void X509DnStringThread(void *arg)
{
    X509DnThreadArg *threadArg = (X509DnThreadArg *)arg;
    uint32_t expectLen = (uint32_t)strlen(threadArg->expectDn);
    threadArg->result = BSL_INTERNAL_EXCEPTION;

    for (uint32_t i = 0; i < 200; i++) {
        BSL_Buffer dn = {0};
        int32_t ret = HITLS_X509_CertCtrl(threadArg->cert, HITLS_X509_GET_ISSUER_DN_STR, &dn, sizeof(BSL_Buffer));
        if (ret != HITLS_PKI_SUCCESS) {
            threadArg->result = ret;
            return;
        }
        if (dn.data == NULL || dn.dataLen != expectLen || memcmp(dn.data, threadArg->expectDn, expectLen) != 0) {
            BSL_SAL_FREE(dn.data);
            threadArg->result = BSL_INTERNAL_EXCEPTION;
            return;
        }
        BSL_SAL_FREE(dn.data);
    }
    threadArg->result = HITLS_PKI_SUCCESS;
}

static void X509DnCtrlThread(void *arg)
{
    X509DnCtrlThreadArg *threadArg = (X509DnCtrlThreadArg *)arg;
    threadArg->result = BSL_INTERNAL_EXCEPTION;

    for (uint32_t i = 0; i < 200; i++) {
        BSL_Buffer dn = {0};
        int32_t ret = HITLS_X509_CertCtrl(threadArg->cert, threadArg->ctrlCmd, &dn, sizeof(BSL_Buffer));
        if (ret != HITLS_PKI_SUCCESS) {
            threadArg->result = ret;
            return;
        }
        if (dn.data == NULL || dn.dataLen != threadArg->expectLen ||
            memcmp(dn.data, threadArg->expectDn, threadArg->expectLen) != 0) {
            BSL_SAL_FREE(dn.data);
            threadArg->result = BSL_INTERNAL_EXCEPTION;
            return;
        }
        BSL_SAL_FREE(dn.data);
    }
    threadArg->result = HITLS_PKI_SUCCESS;
}

static void X509CanonNameThread(void *arg)
{
    X509CanonNameThreadArg *threadArg = (X509CanonNameThreadArg *)arg;
    threadArg->result = BSL_INTERNAL_EXCEPTION;

    for (uint32_t i = 0; i < 200; i++) {
        BSL_ASN1_Buffer canonName = {0};
        int32_t ret = HITLS_X509_EncodeCanonNameList(threadArg->nameList, &canonName);
        if (ret != HITLS_PKI_SUCCESS) {
            threadArg->result = ret;
            return;
        }
        if (canonName.buff == NULL || canonName.len != threadArg->expectLen ||
            memcmp(canonName.buff, threadArg->expectDer, threadArg->expectLen) != 0 ||
            threadArg->nameList->curr != threadArg->expectCurr) {
            BSL_SAL_Free(canonName.buff);
            return;
        }
        BSL_SAL_Free(canonName.buff);
    }
    threadArg->result = HITLS_PKI_SUCCESS;
}

#if (defined(HITLS_PKI_X509_CRT_PARSE) || defined(HITLS_PKI_X509_CRL_PARSE) || defined(HITLS_PKI_X509_CSR_PARSE)) && \
    defined(HITLS_PKI_X509_VFY)
static void X509CmpNameThread(void *arg)
{
    X509CmpNameThreadArg *threadArg = (X509CmpNameThreadArg *)arg;
    threadArg->result = BSL_INTERNAL_EXCEPTION;

    for (uint32_t i = 0; i < 200; i++) {
        if (HITLS_X509_CmpNameNode(threadArg->nameListA, threadArg->nameListB) != HITLS_PKI_SUCCESS ||
            threadArg->nameListA->curr != threadArg->expectCurrA ||
            threadArg->nameListB->curr != threadArg->expectCurrB) {
            return;
        }
    }
    threadArg->result = HITLS_PKI_SUCCESS;
}
#endif

static HITLS_X509_NameNode *GetLayer2NameNode(BslList *list)
{
    for (BslListNode *nodeIt = BSL_LIST_FirstNode(list); nodeIt != NULL;
        nodeIt = BSL_LIST_GetNextNode(list, nodeIt)) {
        HITLS_X509_NameNode *node = (HITLS_X509_NameNode *)BSL_LIST_GetData(nodeIt);
        if (node != NULL && node->layer == 2) {
            return node;
        }
    }
    return NULL;
}

/* BEGIN_CASE */
void SDV_HITLS_X509_FreeStoreCtx_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    HITLS_X509_StoreCtxFree(NULL);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_CtrlStoreCtx_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(NULL, 0, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    HITLS_X509_StoreCtx storeCtx = {0};
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(&storeCtx, 0, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_VerifyCert_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    ASSERT_EQ(HITLS_X509_CertVerify(NULL, NULL), HITLS_X509_ERR_INVALID_PARAM);
    HITLS_X509_StoreCtx storeCtx = {0};
    ASSERT_EQ(HITLS_X509_CertVerify(&storeCtx, NULL), HITLS_X509_ERR_INVALID_PARAM);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_BuildCertChain_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    ASSERT_EQ(HITLS_X509_CertChainBuild(NULL, false, NULL, NULL), HITLS_X509_ERR_INVALID_PARAM);
    HITLS_X509_StoreCtx storeCtx = {0};
    ASSERT_EQ(HITLS_X509_CertChainBuild(&storeCtx, false, NULL, NULL), HITLS_X509_ERR_INVALID_PARAM);
    HITLS_X509_Cert cert = {0};
    ASSERT_EQ(HITLS_X509_CertChainBuild(&storeCtx, false, &cert, NULL), HITLS_X509_ERR_INVALID_PARAM);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_FreeCert_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    HITLS_X509_CertFree(NULL);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_ParseBuffCert_TC001(void)
{
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    uint8_t buffData[10] = {0};
    BSL_GLOBAL_Init();

    ASSERT_EQ(HITLS_X509_CertParseBuff(0, NULL, NULL), HITLS_X509_ERR_INVALID_PARAM);
    BSL_Buffer buff = {0};
    ASSERT_EQ(HITLS_X509_CertParseBuff(0, &buff, NULL), HITLS_X509_ERR_INVALID_PARAM);
    buff.data = buffData;
    ASSERT_EQ(HITLS_X509_CertParseBuff(0, &buff, NULL), HITLS_X509_ERR_INVALID_PARAM);
    buff.dataLen = 1;
    ASSERT_EQ(HITLS_X509_CertParseBuff(0, &buff, NULL), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertParseBuff(0xff, &buff, &cert), HITLS_X509_ERR_FORMAT_UNSUPPORT);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_ParseFileCert_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, NULL, NULL), BSL_NULL_INPUT);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/asn1/nist384ca.crt", NULL),
        HITLS_X509_ERR_INVALID_PARAM);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_CtrlCert_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    ASSERT_EQ(HITLS_X509_CertCtrl(NULL, 0xff, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    HITLS_X509_Cert cert = {0};
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, 0x7fffffff, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_ENCODELEN, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_ENCODELEN, &cert, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_ENCODE, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_PUBKEY, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_PUBKEY, &cert, 0), CRYPT_NULL_INPUT);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_SIGNALG, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_SIGNALG, &cert, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_SIGN_MDALG, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_SIGN_MDALG, &cert, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_REF_UP, NULL, 0), BSL_INVALID_ARG);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_REF_UP, &cert, 0), BSL_INVALID_ARG);

    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_SUBJECT_DN_STR, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_ISSUER_DN_STR, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_SERIALNUM, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_BEFORE_TIME_STR, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_GET_AFTER_TIME_STR, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_EXT_GET_KUSAGE, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(&cert, HITLS_X509_EXT_GET_KUSAGE, &cert, 0), HITLS_X509_ERR_INVALID_PARAM);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_DupCert_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    HITLS_X509_Cert src = {0};
    ASSERT_EQ(HITLS_X509_CertDup(NULL), NULL);
    ASSERT_EQ(HITLS_X509_CertDup(&src), NULL);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_FreeCrl_TC001(void)
{
    HITLS_X509_CrlFree(NULL);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_CtrlCrl_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    ASSERT_EQ(HITLS_X509_CrlCtrl(NULL, 0xff, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    HITLS_X509_Crl crl = {0};
    ASSERT_EQ(HITLS_X509_CrlCtrl(&crl, 0xff, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CrlCtrl(&crl, HITLS_X509_REF_UP, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CrlCtrl(&crl, HITLS_X509_REF_UP, &crl, 0), BSL_INVALID_ARG);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_ParseBuffCrl_TC001(void)
{
    TestMemInit();
    HITLS_X509_Crl *crl = NULL;
    uint8_t buffData[10] = {0};
    BSL_GLOBAL_Init();

    ASSERT_EQ(HITLS_X509_CrlParseBuff(0, NULL, NULL), HITLS_X509_ERR_INVALID_PARAM);
    BSL_Buffer buff = {0};
    ASSERT_EQ(HITLS_X509_CrlParseBuff(0, &buff, NULL), HITLS_X509_ERR_INVALID_PARAM);
    buff.data = buffData;
    ASSERT_EQ(HITLS_X509_CrlParseBuff(0, &buff, NULL), HITLS_X509_ERR_INVALID_PARAM);
    buff.dataLen = 1;
    ASSERT_EQ(HITLS_X509_CrlParseBuff(0, &buff, NULL), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CrlParseBuff(0xff, &buff, &crl), HITLS_X509_ERR_FORMAT_UNSUPPORT);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */ // todo
void SDV_HITLS_X509_ParseFileCrl_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    ASSERT_EQ(HITLS_X509_CrlParseFile(BSL_FORMAT_ASN1, NULL, NULL), BSL_NULL_INPUT);
    ASSERT_EQ(HITLS_X509_CrlParseFile(BSL_FORMAT_ASN1, "../testdata/cert/asn1/ca-1-rsa-sha256-v2.der",
        NULL), HITLS_X509_ERR_INVALID_PARAM);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_CRYPT_EAL_ParseBuffPubKey_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    BSL_Buffer buff = {0};
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, 0xff, &buff, NULL, 0, &pkey), CRYPT_DECODE_NO_SUPPORT_TYPE);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PUBKEY_SUBKEY, NULL, NULL, 0, &pkey), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PUBKEY_RSA, NULL, NULL, 0, &pkey), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PUBKEY_SUBKEY, &buff, NULL, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PUBKEY_RSA, &buff, NULL, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PUBKEY_SUBKEY, &buff, NULL, 0, &pkey), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PUBKEY_RSA, &buff, NULL, 0, &pkey), CRYPT_INVALID_ARG);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_CRYPT_EAL_ParseFilePubKey_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(0xff, 0, NULL, NULL, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, NULL, NULL, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY,
        "../testdata/cert/asn1/prime256v1pub.der", NULL, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PUBKEY_RSA, NULL, NULL, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PUBKEY_RSA,
        "../testdata/cert/asn1/rsa2048pub_pkcs1.der", NULL, 0, NULL), CRYPT_INVALID_ARG);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_CRYPT_EAL_ParseBuffPriKey_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    BSL_Buffer buff = {0};
    uint8_t pwd = 0;
    CRYPT_EAL_PkeyCtx *key = NULL;
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, 0xff, &buff, &pwd, 0, &key), CRYPT_DECODE_NO_SUPPORT_TYPE);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_ECC, NULL, &pwd, 0, &key), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_RSA, NULL, &pwd, 0, &key), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_PKCS8_UNENCRYPT, NULL, &pwd, 0, &key), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_PKCS8_ENCRYPT, NULL, &pwd, 0, &key), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_ECC, &buff, NULL, 0, &key), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_RSA, &buff, NULL, 0, &key), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &buff, NULL, 0, &key), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_PKCS8_ENCRYPT, &buff, NULL, 0, &key), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_ECC, &buff, &pwd, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_RSA, &buff, &pwd, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &buff, &pwd, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_PKCS8_ENCRYPT, &buff, &pwd, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_ECC, &buff, &pwd, 0, &key), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_RSA, &buff, &pwd, 0, &key), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &buff, &pwd, 0, &key), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(0, CRYPT_PRIKEY_PKCS8_ENCRYPT, &buff, &pwd, 0, &key), CRYPT_INVALID_ARG);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_CRYPT_EAL_ParseFilePriKey_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(0xff, 0, NULL, NULL, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_ECC, NULL, NULL, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_ECC,
        "../testdata/cert/asn1/prime256v1.der", NULL, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_RSA, NULL, NULL, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_RSA,
        "../testdata/cert/asn1/rsa2048key_pkcs1.der", NULL, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, NULL, NULL, 0,
        NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        "../testdata/cert/asn1/prime256v1_pkcs8.der", NULL, 0, NULL), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_ENCRYPT, NULL, NULL, 0, NULL),
        CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_ENCRYPT,
        "../testdata/cert/asn1/prime256v1_pkcs8_enc.der", NULL, 0, NULL), CRYPT_INVALID_ARG);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_CRYPT_EAL_ParseFilePriKeyFormat_TC001(int format, int type, char *path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_ParseFilePriKeyFormat_TC002
 * @title Test private key file decode failure path with expected return code
 * @precon Prepare a private key file and its expected decode result
 * @brief
 *   1. Initialize the test memory and global state.
 *   2. Decode the specified private key file with the given format and type.
 *   3. Check that the returned error code matches the expected value.
 * @expect
 *   1. The private key decode result matches the expected return code.
 *   2. The allocated key context is released correctly.
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_ParseFilePriKeyFormat_TC002(int format, int type, char *path, int ret)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), ret);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_CRYPT_EAL_ParseFilePubKeyFormat_TC001(int format, int type, char *path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_ParseFilePubKeyFormat_TC002
 * @title Test public key file decode failure path with expected return code
 * @precon Prepare a public key file and its expected decode result
 * @brief
 *   1. Initialize the test memory and global state.
 *   2. Decode the specified public key file with the given format and type.
 *   3. Check that the returned error code matches the expected value.
 * @expect
 *   1. The public key decode result matches the expected return code.
 *   2. The allocated key context is released correctly.
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_ParseFilePubKeyFormat_TC002(int format, int type, char *path, int ret)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), ret);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_COMPOSITE_PARSE_KEY_MULTI_FAMILY_TC001
 * @title Test composite DER key parsing across multiple algorithm families
 * @precon Prepare composite DER public/private key files with expected paraId
 * @brief
 *   1. Initialize the test memory and global state.
 *   2. Decode the specified composite key file.
 *   3. Verify the decoded key id and paraId.
 * @expect
 *   1. Composite DER key parsing succeeds.
 *   2. The decoded key keeps CRYPT_PKEY_COMPOSITE and the expected paraId.
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_COMPOSITE_PARSE_KEY_MULTI_FAMILY_TC001(int format, int type, char *path, int expectParaId)
{
#if !defined(HITLS_CRYPTO_COMPOSITE_SIGN) || !defined(HITLS_CRYPTO_CODECSKEY) || \
    !defined(HITLS_BSL_SAL_FILE) || !defined(HITLS_CRYPTO_KEY_DECODE)
    (void)format;
    (void)type;
    (void)path;
    (void)expectParaId;
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *key = NULL;
    TestMemInit();
    BSL_GLOBAL_Init();

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), CRYPT_SUCCESS);
    ASSERT_TRUE(key != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(key), CRYPT_PKEY_COMPOSITE);
    ASSERT_EQ(CRYPT_EAL_PkeyGetParaId(key), expectParaId);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EncodeNameList_TC001(int format, char *certPath, Hex *expect)
{
    HITLS_X509_Cert *cert = NULL;
    BSL_ASN1_Buffer name = {0};

    TestMemInit();
    BSL_GLOBAL_Init();
    ASSERT_EQ(HITLS_X509_CertParseFile(format, certPath, &cert), 0);
    ASSERT_EQ(HITLS_X509_EncodeNameList(cert->tbs.issuerName, &name), 0);

    ASSERT_COMPARE("Encode names", name.buff, name.len, expect->x, expect->len);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_SAL_Free(name.buff);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EncodeNameList_EMPTY_TC001(void)
{
#if defined(HITLS_PKI_X509_CRT_GEN) && defined(HITLS_PKI_X509_CRT_AUTH)
    HITLS_X509_Cert *cert = NULL;
    BSL_ASN1_List *emptyList = NULL;
    BSL_ASN1_Buffer name = {0};
    BSL_Buffer encoded = {0};
    const uint8_t expected[] = {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0};

    TestMemInit();
    BSL_GLOBAL_Init();

    ASSERT_EQ(HITLS_X509_EncodeNameList(NULL, &name), BSL_INVALID_ARG);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_INVALID_ARG);

    emptyList = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    ASSERT_TRUE(emptyList != NULL);
    ASSERT_EQ(HITLS_X509_EncodeNameList(emptyList, NULL), BSL_INVALID_ARG);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_INVALID_ARG);
    ASSERT_EQ(HITLS_X509_EncodeNameList(emptyList, &name), HITLS_PKI_SUCCESS);
    ASSERT_EQ(name.tag, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE);
    ASSERT_EQ(name.len, 0);
    ASSERT_TRUE(name.buff == NULL);
    ASSERT_TRUE(TestIsErrStackEmpty());

    BSL_ASN1_Buffer reused = {BSL_ASN1_TAG_SEQUENCE, 1, (uint8_t *)expected};
    ASSERT_EQ(HITLS_X509_EncodeNameList(emptyList, &reused), BSL_INVALID_ARG);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_INVALID_ARG);

    cert = HITLS_X509_CertNew();
    ASSERT_TRUE(cert != NULL);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ENCODE_SUBJECT_DN, &encoded, sizeof(BSL_Buffer *)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(encoded.dataLen, sizeof(expected));
    ASSERT_COMPARE("empty subject DN", encoded.data, encoded.dataLen, expected, sizeof(expected));
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_Free(encoded.data);
    BSL_LIST_FREE(emptyList, NULL);
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_Set_Api_TC001(void)
{
    HITLS_X509_Ext *ext = NULL;
    HITLS_X509_ExtBCons bCons = {true, true, 1};

    TestMemInit();

    /* 1 Test set the bcons once */
    /* 1.1 Test calloc failure in HITLS_X509_SetExtList */
    ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_TRUE_AND_LOG("ext != NULL 1", ext != NULL);
    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
    STUB_ResetMallocCount();
    STUB_SetMallocFailIndex(0);
    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_SET_BCONS, &bCons, sizeof(HITLS_X509_ExtBCons)), BSL_MALLOC_FAIL);
    STUB_RESTORE(BSL_SAL_Malloc);
    HITLS_X509_ExtFree(ext);

    /* 1.2 Test dump failure in HITLS_X509_SetExtList */
    ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_TRUE_AND_LOG("ext != NULL 2", ext != NULL);
    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
    STUB_ResetMallocCount();
    STUB_SetMallocFailIndex(1);
    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_SET_BCONS, &bCons, sizeof(HITLS_X509_ExtBCons)), BSL_DUMP_FAIL);
    STUB_RESTORE(BSL_SAL_Malloc);
    HITLS_X509_ExtFree(ext);

    /* 1.3 Test encodeExt failure in HITLS_X509_SetExtList when adding new extension */
    ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_TRUE_AND_LOG("ext != NULL 3", ext != NULL);
    STUB_REPLACE(BSL_ASN1_EncodeTemplate, STUB_BSL_ASN1_EncodeTemplate);
    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_SET_BCONS, &bCons, sizeof(HITLS_X509_ExtBCons)), BSL_ASN1_FAIL);
    STUB_RESTORE(BSL_ASN1_EncodeTemplate);
    HITLS_X509_ExtFree(ext);

    /* 1.4 Test BSL_LIST_AddElement failure in HITLS_X509_SetExtList */
    ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_TRUE_AND_LOG("ext != NULL 4", ext != NULL);
    STUB_REPLACE(BSL_LIST_AddElement, STUB_BSL_LIST_AddElement);
    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_SET_BCONS, &bCons, sizeof(HITLS_X509_ExtBCons)), BSL_LIST_FULL);
    STUB_RESTORE(BSL_LIST_AddElement);
    HITLS_X509_ExtFree(ext);

    /* 2 Test set the bcons twice (replace existing extension) */
    /* 2.1 Test encodeExt failure in HITLS_X509_SetExtList */
    ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_TRUE_AND_LOG("ext != NULL 5", ext != NULL);
    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_SET_BCONS, &bCons, sizeof(HITLS_X509_ExtBCons)), 0);
    STUB_REPLACE(BSL_ASN1_EncodeTemplate, STUB_BSL_ASN1_EncodeTemplate);
    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_SET_BCONS, &bCons, sizeof(HITLS_X509_ExtBCons)), BSL_ASN1_FAIL);
    STUB_RESTORE(BSL_ASN1_EncodeTemplate);
    HITLS_X509_ExtFree(ext);

    /* 2.2 Test set the bcons twice successfully */
    ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_TRUE_AND_LOG("ext != NULL 6", ext != NULL);
    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_SET_BCONS, &bCons, sizeof(HITLS_X509_ExtBCons)), 0);
    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_SET_BCONS, &bCons, sizeof(HITLS_X509_ExtBCons)), 0);
    ASSERT_EQ(BSL_LIST_COUNT(ext->extList), 1);
    HITLS_X509_ExtFree(ext);
    ext = NULL;

EXIT:
    STUB_RESTORE(BSL_SAL_Malloc);
    HITLS_X509_ExtFree(ext);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_SetGeneric_Api_TC001(void)
{
    int32_t invalid = HITLS_X509_ERR_INVALID_PARAM;
    uint8_t oid[] = {0x01};
    uint8_t value[] = {0x01};
    HITLS_X509_ExtGeneric generic = {true, {oid, sizeof(oid)}, {value, sizeof(value)}};
    HITLS_X509_Ext *ext = NULL;
    HITLS_X509_Ext *extForMalloc = NULL;
    uint32_t totalMallocCount = 0;

    TestMemInit();
    ext = X509_ExtNew(NULL, HITLS_X509_EXT_TYPE_CERT);
    ASSERT_TRUE_AND_LOG("new cert ext", ext != NULL);
    extForMalloc = X509_ExtNew(NULL, HITLS_X509_EXT_TYPE_CERT);
    ASSERT_TRUE_AND_LOG("new cert ext for malloc", extForMalloc != NULL);

    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_SET_GENERIC, &generic, 0), invalid);

    // error: oid is null
    generic.oid.data = NULL;
    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_SET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), invalid);
    generic.oid.data = oid;

    // error: oid is empty
    generic.oid.dataLen = 0;
    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_SET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), invalid);
    generic.oid.dataLen = sizeof(oid);

    // error: value is null
    generic.value.data = NULL;
    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_SET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), invalid);
    generic.value.data = value;

    // error: value is empty
    generic.value.dataLen = 0;
    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_SET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), invalid);
    generic.value.dataLen = sizeof(value);

    /* Mock malloc fail in X509_ExtCtrl */
    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
    // success: first set generic extension
    STUB_EnableMallocFail(false);
    STUB_ResetMallocCount();
    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_SET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), 0);
    ASSERT_EQ(BSL_LIST_COUNT(ext->extList), 1);
    totalMallocCount = STUB_GetMallocCallCount();

    // error: first set generic extension with malloc fail
    STUB_EnableMallocFail(true);
    for (uint32_t i = 0; i < totalMallocCount; i++) {
        STUB_ResetMallocCount();
        STUB_SetMallocFailIndex(i);
        ASSERT_NE(X509_ExtCtrl(extForMalloc, HITLS_X509_EXT_SET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), 0);
    }

    STUB_EnableMallocFail(false);
    ASSERT_EQ(X509_ExtCtrl(extForMalloc, HITLS_X509_EXT_SET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), 0);

    // success: replace existing extension
    STUB_ResetMallocCount();
    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_SET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), 0);
    ASSERT_EQ(BSL_LIST_COUNT(ext->extList), 1);
    totalMallocCount = STUB_GetMallocCallCount();

    // error: replace existing extension with malloc fail
    STUB_EnableMallocFail(true);
    for (uint32_t i = 0; i < totalMallocCount; i++) {
        STUB_ResetMallocCount();
        STUB_SetMallocFailIndex(i);
        ASSERT_NE(X509_ExtCtrl(extForMalloc, HITLS_X509_EXT_SET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), 0);
    }

EXIT:
    HITLS_X509_ExtFree(ext);
    HITLS_X509_ExtFree(extForMalloc);
    STUB_RESTORE(BSL_SAL_Malloc);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_GetGeneric_Api_TC001(void)
{
    int32_t invalid = HITLS_X509_ERR_INVALID_PARAM;
    int32_t notFound = HITLS_X509_ERR_EXT_NOT_FOUND;
    uint8_t oid[] = {0x01};
    uint8_t value[] = {0x01};
    HITLS_X509_ExtGeneric generic = {true, {oid, sizeof(oid)}, {value, sizeof(value)}};
    HITLS_X509_Ext *ext = NULL;

    TestMemInit();
    ext = X509_ExtNew(NULL, HITLS_X509_EXT_TYPE_CERT);
    ASSERT_TRUE_AND_LOG("new cert ext", ext != NULL);

    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_GET_GENERIC, &generic, 0), invalid);

    // error: oid is null
    generic.oid.data = NULL;
    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_GET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), invalid);
    generic.oid.data = oid;

    // error: oid is empty
    generic.oid.dataLen = 0;
    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_GET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), invalid);
    generic.oid.dataLen = sizeof(oid);

    // error: value is not null
    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_GET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), invalid);
    generic.value.data = NULL;

    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_GET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), notFound);

    // success: set generic extension
    generic.value.data = value;
    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_SET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), 0);

    // error: get generic extension with malloc fail
    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
    STUB_EnableMallocFail(true);
    STUB_ResetMallocCount();
    STUB_SetMallocFailIndex(0); // mock malloc fail in BSL_SAL_Dump
    generic.value.data = NULL;
    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_GET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), BSL_DUMP_FAIL);

    // success: get generic extension
    STUB_EnableMallocFail(false);
    ASSERT_EQ(X509_ExtCtrl(ext, HITLS_X509_EXT_GET_GENERIC, &generic, sizeof(HITLS_X509_ExtGeneric)), 0);

    ASSERT_COMPARE("generic.value.data", generic.value.data, generic.value.dataLen, value, sizeof(value));

EXIT:
    HITLS_X509_ExtFree(ext);
    BSL_SAL_Free(generic.value.data);
    STUB_RESTORE(BSL_SAL_Malloc);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_SetBCons_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);

    HITLS_X509_Ext *ext = &cert->tbs.ext;
    HITLS_X509_CertExt *certExt = (HITLS_X509_CertExt *)ext->extData;
    ASSERT_EQ(certExt->extFlags, 0);
    ASSERT_EQ(certExt->isCa, false);
    ASSERT_EQ(certExt->maxPathLen, -1);

    HITLS_X509_ExtBCons bCons = {true, true, 1};

    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_SET_BCONS, &bCons, 0), HITLS_X509_ERR_EXT_UNSUPPORT);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_BCONS, &bCons, 0), HITLS_X509_ERR_INVALID_PARAM);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_BCONS, &bCons, sizeof(HITLS_X509_ExtBCons)), 0);
    ASSERT_EQ(BSL_LIST_COUNT(ext->extList), 1);
    ASSERT_NE(certExt->extFlags & HITLS_X509_EXT_FLAG_BCONS, 0);
    ASSERT_EQ(certExt->isCa, true);
    ASSERT_EQ(certExt->maxPathLen, 1);

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_SetAkiSki_TC001(Hex *kid)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);

    HITLS_X509_Ext *ext = &cert->tbs.ext;
    HITLS_X509_ExtAki aki = {true, {kid->x, kid->len}, NULL, {0}};
    HITLS_X509_ExtSki ski = {true, {kid->x, kid->len}};

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SKI, &ski, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_AKI, &aki, 0), HITLS_X509_ERR_INVALID_PARAM);

    aki.kid.dataLen = 0;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_AKI, &aki, sizeof(HITLS_X509_ExtAki)),
        HITLS_X509_ERR_EXT_KID);
    aki.kid.dataLen = kid->len;

    ski.kid.dataLen = 0;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SKI, &ski, sizeof(HITLS_X509_ExtSki)),
        HITLS_X509_ERR_EXT_KID);
    ski.kid.dataLen = kid->len;

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_AKI, &aki, sizeof(HITLS_X509_ExtAki)), 0);
    ASSERT_EQ(BSL_LIST_COUNT(ext->extList), 1);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SKI, &ski, sizeof(HITLS_X509_ExtSki)), 0);
    ASSERT_NE(ext->flag & HITLS_X509_EXT_FLAG_GEN, 0);
    ASSERT_EQ(BSL_LIST_COUNT(ext->extList), 1 + 1);
EXIT:
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_SetKeyUsage_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);

    HITLS_X509_Ext *ext = &cert->tbs.ext;
    HITLS_X509_CertExt *certExt = (HITLS_X509_CertExt *)ext->extData;
    ASSERT_EQ(certExt->keyUsage, 0);

    HITLS_X509_ExtKeyUsage ku = {true, 0};

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_KUSAGE, &ku, 0), HITLS_X509_ERR_INVALID_PARAM);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_KUSAGE, &ku, sizeof(HITLS_X509_ExtKeyUsage)),
              HITLS_X509_ERR_EXT_KU);

    ku.keyUsage = HITLS_X509_EXT_KU_DIGITAL_SIGN | HITLS_X509_EXT_KU_NON_REPUDIATION |
        HITLS_X509_EXT_KU_KEY_ENCIPHERMENT | HITLS_X509_EXT_KU_DATA_ENCIPHERMENT | HITLS_X509_EXT_KU_KEY_AGREEMENT |
        HITLS_X509_EXT_KU_KEY_CERT_SIGN | HITLS_X509_EXT_KU_CRL_SIGN | HITLS_X509_EXT_KU_ENCIPHER_ONLY |
        HITLS_X509_EXT_KU_DECIPHER_ONLY;
    ku.keyUsage = ~ku.keyUsage;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_KUSAGE, &ku, sizeof(HITLS_X509_ExtKeyUsage)),
              HITLS_X509_ERR_EXT_KU);

    ku.keyUsage = ~ku.keyUsage;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_KUSAGE, &ku, sizeof(HITLS_X509_ExtKeyUsage)), 0);
    ASSERT_EQ(BSL_LIST_COUNT(ext->extList), 1);
    ASSERT_NE(certExt->extFlags & HITLS_X509_EXT_FLAG_KUSAGE, 0);
    ASSERT_NE(ext->flag & HITLS_X509_EXT_FLAG_GEN, 0);

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_SetExtendKeyUsage_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);
    BslList *oidList = BSL_LIST_New(sizeof(BSL_Buffer));
    ASSERT_NE(oidList, NULL);

    HITLS_X509_Ext *ext = &cert->tbs.ext;
    HITLS_X509_ExtExKeyUsage exku = {true, NULL};

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_EXKUSAGE, &exku, 0), HITLS_X509_ERR_INVALID_PARAM);

    // error: list is null
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_EXKUSAGE, &exku, sizeof(HITLS_X509_ExtExKeyUsage)),
              HITLS_X509_ERR_EXT_EXTENDED_KU);
    // werror: list is empty
    exku.oidList = oidList;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_EXKUSAGE, &exku, sizeof(HITLS_X509_ExtExKeyUsage)),
              HITLS_X509_ERR_EXT_EXTENDED_KU);
    // error: oid is null
    BSL_Buffer emptyOid = {0};
    ASSERT_EQ(BSL_LIST_AddElement(oidList, &emptyOid, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_EXKUSAGE, &exku, sizeof(HITLS_X509_ExtExKeyUsage)),
              HITLS_X509_ERR_EXT_EXTENDED_KU_ELE);
    BSL_LIST_DeleteAll(oidList, FreeListData);

    // success: normal oid
    BslOidString *oid = BSL_OBJ_GetOID(BSL_CID_KP_SERVERAUTH);
    ASSERT_NE(oid, NULL);
    BSL_Buffer oidBuff = {(uint8_t *)oid->octs, oid->octetLen};
    ASSERT_EQ(BSL_LIST_AddElement(oidList, &oidBuff, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_EXKUSAGE, &exku, sizeof(HITLS_X509_ExtExKeyUsage)), 0);
    ASSERT_NE(ext->flag & HITLS_X509_EXT_FLAG_GEN, 0);

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_LIST_FREE(oidList, FreeListData);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_SetSan_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);
    BslList *list = BSL_LIST_New(sizeof(HITLS_X509_GeneralName));
    ASSERT_NE(list, NULL);

    HITLS_X509_Ext *ext = &cert->tbs.ext;
    HITLS_X509_ExtSan san = {true, NULL};

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SAN, &san, 0), HITLS_X509_ERR_INVALID_PARAM);

    // error: list is null
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SAN, &san, sizeof(HITLS_X509_ExtSan)),
        HITLS_X509_ERR_EXT_SAN);
    // error: list is empty
    san.names = list;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SAN, &san, sizeof(HITLS_X509_ExtSan)),
        HITLS_X509_ERR_EXT_SAN);
    // error: list data content is null
    HITLS_X509_GeneralName empty = {0};
    ASSERT_EQ(BSL_LIST_AddElement(list, &empty, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SAN, &san, sizeof(HITLS_X509_ExtSan)),
              HITLS_X509_ERR_EXT_SAN_ELE);
    BSL_LIST_DeleteAll(list, FreeListData);

    // error: name type
    char *email = "test@a.com";
    HITLS_X509_GeneralName errType = {HITLS_X509_GN_MAX, {(uint8_t *)email, (uint32_t)strlen(email)}};
    ASSERT_EQ(BSL_LIST_AddElement(list, &errType, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SAN, &san, sizeof(HITLS_X509_ExtSan)),
              HITLS_X509_ERR_EXT_GN_UNSUPPORT);
    BSL_LIST_DeleteAll(list, FreeListData);
    // success
    HITLS_X509_GeneralName nomal = {HITLS_X509_GN_EMAIL, {(uint8_t *)email, (uint32_t)strlen(email)}};
    ASSERT_EQ(BSL_LIST_AddElement(list, &nomal, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SAN, &san, sizeof(HITLS_X509_ExtSan)), 0);
    ASSERT_NE(ext->flag & HITLS_X509_EXT_FLAG_GEN, 0);

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_LIST_FREE(list, FreeListData);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_EncodeBCons_TC001(int critical, int isCa, int maxPathLen, Hex *expect)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    int8_t tag = BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE;
    HITLS_X509_ExtBCons bCons = {critical, isCa, maxPathLen};
    BSL_ASN1_Buffer encode = {0};

    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_BCONS, &bCons, sizeof(HITLS_X509_ExtBCons)), 0);
    ASSERT_EQ(HITLS_X509_EncodeExt(tag, cert->tbs.ext.extList, &encode), HITLS_PKI_SUCCESS);
    ASSERT_EQ(encode.len, expect->len);
    ASSERT_COMPARE("Ext: bCons", encode.buff, encode.len, expect->x, expect->len);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
    BSL_SAL_Free(encode.buff);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_EncodeExtendKeyUsage_TC001(int critical, Hex *oid1, Hex *oid2, Hex *expect)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    int8_t tag = BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE;
    BSL_ASN1_Buffer encode = {0};
    HITLS_X509_ExtExKeyUsage exku = {critical, NULL};

    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);
    exku.oidList = BSL_LIST_New(sizeof(BSL_Buffer));
    ASSERT_NE(exku.oidList, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(exku.oidList, oid1, BSL_LIST_POS_END), 0);
    ASSERT_EQ(BSL_LIST_AddElement(exku.oidList, oid2, BSL_LIST_POS_END), 0);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_EXKUSAGE, &exku, sizeof(HITLS_X509_ExtExKeyUsage)),
              0);
    ASSERT_EQ(HITLS_X509_EncodeExt(tag, cert->tbs.ext.extList, &encode), HITLS_PKI_SUCCESS);
    ASSERT_EQ(encode.len, expect->len);
    ASSERT_COMPARE("Ext: extendKeyUsage", encode.buff, encode.len, expect->x, expect->len);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_LIST_DeleteAll(exku.oidList, FreeListData);
    BSL_SAL_Free(exku.oidList);
    BSL_SAL_Free(encode.buff);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_AddDnName_TC001(int unknownCid, int cid, Hex *oid, Hex *value)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    BslList *list = BSL_LIST_New(1);
    ASSERT_TRUE(list != NULL);

    HITLS_X509_DN unknownName[1] = {{unknownCid, value->x, value->len}};
    HITLS_X509_DN dnName[1] = {{cid, value->x, value->len}};
    HITLS_X509_DN dnNullName[1] = {{cid, NULL, value->len}};
    HITLS_X509_DN dnZeroLenName[1] = {{cid, value->x, 0}};
    ASSERT_EQ(HITLS_X509_AddDnName(list, unknownName, 1), HITLS_X509_ERR_SET_DNNAME_UNKNOWN);

    ASSERT_EQ(HITLS_X509_AddDnName(list, dnName, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_AddDnName(list, NULL, 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_AddDnName(list, dnNullName, 1), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_AddDnName(list, dnZeroLenName, 1), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_AddDnName(list, dnName, 1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(list), 2); // layer 1 and layer 2

    HITLS_X509_NameNode **node = BSL_LIST_First(list);
    ASSERT_EQ((*node)->layer, 1); // layer 1
    ASSERT_EQ((*node)->nameType.tag, 0);
    ASSERT_EQ((*node)->nameType.buff, NULL);
    ASSERT_EQ((*node)->nameType.len, 0);
    ASSERT_EQ((*node)->nameValue.tag, 0);
    ASSERT_EQ((*node)->nameValue.buff, NULL);
    ASSERT_EQ((*node)->nameValue.len, 0);
    node = BSL_LIST_Next(list);
    ASSERT_EQ((*node)->layer, 2); // layer 2
    ASSERT_EQ((*node)->nameType.tag, BSL_ASN1_TAG_OBJECT_ID);
    ASSERT_COMPARE("nameOid", (*node)->nameType.buff, (*node)->nameType.len, oid->x, oid->len);
    ASSERT_EQ((*node)->nameValue.tag, BSL_ASN1_TAG_UTF8STRING);
    ASSERT_COMPARE("nameValue", (*node)->nameValue.buff, (*node)->nameValue.len, value->x, value->len);

    /* subject name can add repeat name */
    ASSERT_EQ(HITLS_X509_AddDnName(list, dnName, 1), HITLS_PKI_SUCCESS);

    list->count = 100; // 100: the max number of name type.
    ASSERT_EQ(HITLS_X509_AddDnName(list, dnName, 1), HITLS_X509_ERR_SET_DNNAME_TOOMUCH);

EXIT:
    BSL_LIST_FREE(list, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeNameNode);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test SDV_X509_GetNameByCid_TC001
 * @brief Test getting the first matching distinguished name for several CIDs and invalid inputs.
 * @expect The first matching value and its length are returned, and invalid inputs produce errors.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_X509_GetNameByCid_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    uint8_t country[] = "CN";
    uint8_t organization[] = "openHiTLS";
    uint8_t firstCommonName[] = "first-name";
    uint8_t secondCommonName[] = "second-name";
    HITLS_X509_DN names[] = {
        {BSL_CID_AT_COUNTRYNAME, country, sizeof(country) - 1},
        {BSL_CID_AT_ORGANIZATIONNAME, organization, sizeof(organization) - 1},
        {BSL_CID_AT_COMMONNAME, firstCommonName, sizeof(firstCommonName) - 1},
        {BSL_CID_AT_COMMONNAME, secondCommonName, sizeof(secondCommonName) - 1},
    };
    uint8_t *buf = NULL;
    uint32_t len = 0;
    BslList *list = HITLS_X509_DnListNew();
    ASSERT_TRUE(list != NULL);
    ASSERT_EQ(HITLS_X509_AddDnName(list, names, sizeof(names) / sizeof(names[0])), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_GetNameByCid(list, BSL_CID_AT_COUNTRYNAME, &buf, &len), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(buf != NULL);
    ASSERT_EQ(len, sizeof(country) - 1);
    ASSERT_COMPARE("country name", buf, len, country, sizeof(country) - 1);
    BSL_SAL_FREE(buf);

    ASSERT_EQ(HITLS_X509_GetNameByCid(list, BSL_CID_AT_ORGANIZATIONNAME, &buf, &len), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(buf != NULL);
    ASSERT_EQ(len, sizeof(organization) - 1);
    ASSERT_COMPARE("organization name", buf, len, organization, sizeof(organization) - 1);
    BSL_SAL_FREE(buf);

    ASSERT_EQ(HITLS_X509_GetNameByCid(list, BSL_CID_AT_COMMONNAME, &buf, &len), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(buf != NULL);
    ASSERT_EQ(len, sizeof(firstCommonName) - 1);
    ASSERT_COMPARE("first common name", buf, len, firstCommonName, sizeof(firstCommonName) - 1);
    BSL_SAL_FREE(buf);

    ASSERT_EQ(HITLS_X509_GetNameByCid(list, BSL_CID_AT_LOCALITYNAME, &buf, &len),
        HITLS_X509_ERR_ATTR_NOT_FOUND);
    ASSERT_EQ(buf, NULL);
    ASSERT_EQ(HITLS_X509_GetNameByCid(NULL, BSL_CID_AT_COMMONNAME, &buf, &len),
        HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_GetNameByCid(list, BSL_CID_AT_COMMONNAME, NULL, &len), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_GetNameByCid(list, BSL_CID_AT_COMMONNAME, &buf, NULL), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_GetNameByCid(list, BSL_CID_UNKNOWN, &buf, &len), HITLS_X509_ERR_ATTR_NOT_FOUND);

EXIT:
    BSL_SAL_FREE(buf);
    HITLS_X509_DnListFree(list);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_EncodeSan_TC001(int critical, int type1, int type2, int type3, int type4, int dirCid1,
    int dirCid2, Hex *value, Hex *expect)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    int8_t tag = BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE;
    BSL_ASN1_Buffer encode = {0};
    HITLS_X509_ExtSan san = {critical, NULL};

    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);
    san.names = BSL_LIST_New(sizeof(BSL_Buffer));
    ASSERT_NE(san.names, NULL);

    // Generate san
    BslList *dirNames = HITLS_X509_DnListNew();
    ASSERT_NE(dirNames, NULL);
    HITLS_X509_DN dnName1[1] = {{(BslCid)dirCid1, value->x, value->len}};
    HITLS_X509_DN dnName2[1] = {{(BslCid)dirCid2, value->x, value->len}};
    ASSERT_EQ(HITLS_X509_AddDnName(dirNames, dnName1, 1), 0);
    ASSERT_EQ(HITLS_X509_AddDnName(dirNames, dnName2, 1), 0);
    HITLS_X509_GeneralName names[] = {
        {type1, {value->x, value->len}},
        {type2, {value->x, value->len}},
        {type3, {value->x, value->len}},
        {type4, {value->x, value->len}},
        {HITLS_X509_GN_DNNAME, {(uint8_t *)dirNames, sizeof(BslList *)}},
    };
    for (uint32_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        ASSERT_EQ(BSL_LIST_AddElement(san.names, &names[i], BSL_LIST_POS_END), 0);
    }

    // set san and encode ext
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SAN, &san, sizeof(HITLS_X509_ExtSan)), 0);
    ASSERT_EQ(HITLS_X509_EncodeExt(tag, cert->tbs.ext.extList, &encode), HITLS_PKI_SUCCESS);
    ASSERT_EQ(encode.len, expect->len);
    ASSERT_COMPARE("Ext: san", encode.buff, encode.len, expect->x, expect->len);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_LIST_DeleteAll(san.names, FreeSanListData);
    BSL_SAL_Free(san.names);
    BSL_SAL_Free(encode.buff);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_EncodeKeyUsage_TC001(int critical, int usage, Hex *expect)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    int8_t tag = BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE;
    HITLS_X509_ExtKeyUsage ku = {critical, usage};
    BSL_ASN1_Buffer encode = {0};

    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_KUSAGE, &ku, sizeof(HITLS_X509_ExtKeyUsage)), 0);
    ASSERT_EQ(HITLS_X509_EncodeExt(tag, cert->tbs.ext.extList, &encode), HITLS_PKI_SUCCESS);
    ASSERT_EQ(encode.len, expect->len);
    ASSERT_COMPARE("Ext: keyUsage", encode.buff, encode.len, expect->x, expect->len);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
    BSL_SAL_Free(encode.buff);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_EncodeAKiSki_TC001(int critical1, int critical2, Hex *kid1, Hex *kid2, Hex *expect)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    int8_t tag = BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE;
    HITLS_X509_ExtAki aki = {critical1, {kid1->x, kid1->len}, NULL, {0}};
    HITLS_X509_ExtSki ski = {critical2, {kid2->x, kid2->len}};
    BSL_ASN1_Buffer encode = {0};

    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SKI, &ski, sizeof(HITLS_X509_ExtSki)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_AKI, &aki, sizeof(HITLS_X509_ExtAki)), 0);
    ASSERT_EQ(HITLS_X509_EncodeExt(tag, cert->tbs.ext.extList, &encode), HITLS_PKI_SUCCESS);
    ASSERT_EQ(encode.len, expect->len);
    ASSERT_COMPARE("Ext:aki ski", encode.buff, encode.len, expect->x, expect->len);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
    BSL_SAL_Free(encode.buff);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

typedef struct {
    int32_t type;
    Hex *value;
} TestGeneralNameMap;

/* BEGIN_CASE */
void SDV_X509_EXT_ParseGeneralNames_TC001(Hex *encode, Hex *ip, Hex *uri, Hex *rfc822, Hex *regId, Hex *dns)
{
    TestGeneralNameMap map[] = {
        {HITLS_X509_GN_DNNAME, NULL},
        {HITLS_X509_GN_IP, ip},
        {HITLS_X509_GN_URI, uri},
        {HITLS_X509_GN_OTHER, NULL},
        {HITLS_X509_GN_EMAIL, rfc822},
        {HITLS_X509_GN_RID, regId},
        {HITLS_X509_GN_DNS, dns},
    };

    TestMemInit();
    BslList *list = NULL;
    ASSERT_EQ(HITLS_X509_ParseGeneralNames(encode->x, encode->len, &list), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(list), sizeof(map) / sizeof(map[0]));

    HITLS_X509_GeneralName *name = NULL;
    uint32_t idx = 0;
    for (name = BSL_LIST_GET_FIRST(list); name != NULL; name = BSL_LIST_GET_NEXT(list), idx++) {
        ASSERT_EQ(name->type, map[idx].type);
        if (map[idx].value != NULL) {
            ASSERT_COMPARE("gn", name->value.data, name->value.dataLen, map[idx].value->x, map[idx].value->len);
        }
    }
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_FreeGeneralNames(list);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_ParseSrvName_TC001(Hex *encode, Hex *srv)
{
    TestMemInit();
    BslList *list = NULL;
    ASSERT_EQ(HITLS_X509_ParseGeneralNames(encode->x, encode->len, &list), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(list), 1);

    HITLS_X509_GeneralName *name = BSL_LIST_GET_FIRST(list);
    ASSERT_NE(name, NULL);
    ASSERT_EQ(name->type, HITLS_X509_GN_SRV);
    ASSERT_COMPARE("srv", name->value.data, name->value.dataLen, srv->x, srv->len);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_FreeGeneralNames(list);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_ParseGeneralNames_Error_TC001(Hex *encode, int ret)
{
    BSL_GLOBAL_Init();
    TestMemInit();
    BslList *list = NULL;
    ASSERT_EQ(HITLS_X509_ParseGeneralNames(encode->x, encode->len, &list), ret);
EXIT:
    HITLS_X509_FreeGeneralNames(list);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_ParseSki_TC001(Hex *encode, int ret, Hex *kid)
{
    BSL_GLOBAL_Init();
    TestMemInit();
    HITLS_X509_ExtSki ski = {0};
    HITLS_X509_ExtEntry entry = {BSL_CID_CE_SUBJECTKEYIDENTIFIER, {0}, true, {0, encode->len, encode->x}};

    ASSERT_EQ(HITLS_X509_ParseSubjectKeyId(&entry, &ski), ret);
    if (ret == 0) {
        ASSERT_EQ(ski.critical, entry.critical);
        ASSERT_COMPARE("Subject kid", kid->x, kid->len, ski.kid.data, ski.kid.dataLen);
    }

EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_ParseExtendedKu_TC001(Hex *encode, Hex *ku1, Hex *ku2, Hex *ku3)
{
    BSL_GLOBAL_Init();
    TestMemInit();

    Hex *values[] = {ku1, ku2, ku3};
    uint32_t cnt = sizeof(values) / sizeof(values[0]);
    HITLS_X509_ExtExKeyUsage exku = {0};
    HITLS_X509_ExtEntry entry = {BSL_CID_CE_EXTKEYUSAGE, {0}, true, {0, encode->len, encode->x}};

    ASSERT_EQ(HITLS_X509_ParseExtendedKeyUsage(&entry, &exku), 0);
    ASSERT_EQ(exku.critical, entry.critical);
    ASSERT_EQ(BSL_LIST_COUNT(exku.oidList), cnt);
    uint32_t idx = 0;
    for (BSL_Buffer *data = BSL_LIST_GET_FIRST(exku.oidList); data != NULL; data = BSL_LIST_GET_NEXT(exku.oidList)) {
        ASSERT_COMPARE("Extended key usage", values[idx]->x, values[idx]->len, data->data, data->dataLen);
        idx++;
    }
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_ClearExtendedKeyUsage(&exku);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test SDV_X509_EXT_ParseCrlNumber_TC001
 * @brief Parse crl number, check the parsed value.
 */
/* BEGIN_CASE */
void SDV_X509_EXT_ParseCrlNumber_TC001(int cmd, int cid, Hex *encode, Hex *number, int ret)
{
#ifdef HITLS_PKI_X509_CRL_LITE
    if (cmd == HITLS_X509_EXT_GET_DELTA_CRL) {
        SKIP_TEST();
    }
#endif
    HITLS_X509_Crl *crl = NULL;
    HITLS_X509_ExtCrlNumber parsed = {0};
    HITLS_X509_ExtEntry entry = {cid, {0}, cmd == HITLS_X509_EXT_GET_DELTA_CRL, {0, encode->len, encode->x}};

    TestMemInit();
    crl = HITLS_X509_CrlNew();
    ASSERT_NE(crl, NULL);
    crl->tbs.crlExt.flag = HITLS_X509_EXT_FLAG_PARSE;
    ASSERT_EQ(HITLS_X509_AddListItemDefault(&entry, sizeof(entry), crl->tbs.crlExt.extList), 0);
    ASSERT_EQ(HITLS_X509_CrlCtrl(crl, cmd, &parsed, sizeof(parsed)), ret);
    if (ret == HITLS_PKI_SUCCESS) {
        ASSERT_EQ(parsed.critical, entry.critical);
        ASSERT_COMPARE("crl number", parsed.crlNumber.data, parsed.crlNumber.dataLen, number->x, number->len);
        ASSERT_TRUE(TestIsErrStackEmpty());
    }

EXIT:
    HITLS_X509_CrlFree(crl);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_ParseAki_TC001(Hex *encode, Hex *kid, Hex *serial, int nameCnt)
{
    HITLS_X509_ExtAki aki = {0};
    HITLS_X509_ExtEntry entry = {BSL_CID_CE_AUTHORITYKEYIDENTIFIER, {0}, true, {0, encode->len, encode->x}};

    TestMemInit();
    ASSERT_EQ(HITLS_X509_ParseAuthorityKeyId(&entry, &aki), 0);

    ASSERT_EQ(aki.critical, entry.critical);
    ASSERT_COMPARE("kid", aki.kid.data, aki.kid.dataLen, kid->x, kid->len);
    ASSERT_COMPARE("serial", aki.serialNum.data, aki.serialNum.dataLen, serial->x, serial->len);

    ASSERT_EQ(BSL_LIST_COUNT(aki.issuerName), nameCnt);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_ClearAuthorityKeyId(&aki);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_ParseAia_TC001(Hex *encode, Hex *oid, Hex *location, int descCnt)
{
    TestMemInit();
    HITLS_X509_ExtAia aia = {0};
    HITLS_X509_ExtEntry entry = {BSL_CID_PE_AUTHORITYINFOACCESS, {0}, true, {0, encode->len, encode->x}};

    ASSERT_EQ(HITLS_X509_ParseAia(&entry, &aia), 0);
    ASSERT_EQ(aia.critical, entry.critical);
    ASSERT_EQ(BSL_LIST_COUNT(aia.descriptions), descCnt);
    HITLS_X509_AccessDescription *desc = BSL_LIST_GET_FIRST(aia.descriptions);
    ASSERT_NE(desc, NULL);
    ASSERT_COMPARE("accessMethod", desc->oid.data, desc->oid.dataLen, oid->x, oid->len);
    ASSERT_EQ(desc->location.type, HITLS_X509_GN_URI);
    ASSERT_COMPARE("accessLocation", desc->location.value.data, desc->location.value.dataLen, location->x, location->len);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_ClearAia(&aia);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_ParseTlsFeature_TC001(Hex *encode, int f1, int f2)
{
    TestMemInit();
    HITLS_X509_ExtTlsFeature tlsFeature = {0};
    HITLS_X509_ExtEntry entry = {BSL_CID_CE_TLSFEATURE, {0}, true, {0, encode->len, encode->x}};

    ASSERT_EQ(HITLS_X509_ParseTlsFeature(&entry, &tlsFeature), 0);
    ASSERT_EQ(tlsFeature.critical, entry.critical);
    ASSERT_EQ(BSL_LIST_COUNT(tlsFeature.features), 2);
    int32_t *feat = BSL_LIST_GET_FIRST(tlsFeature.features);
    ASSERT_NE(feat, NULL);
    ASSERT_EQ(*feat, f1);
    feat = BSL_LIST_GET_NEXT(tlsFeature.features);
    ASSERT_NE(feat, NULL);
    ASSERT_EQ(*feat, f2);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_ClearTlsFeature(&tlsFeature);
}
/* END_CASE */

/**
 * @test SDV_X509_EXT_CheckAkiSerial_TC001
 * @brief Padded AKI serials must match the issuer's serial; different values or lengths must fail
 */
/* BEGIN_CASE */
void SDV_X509_EXT_CheckAkiSerial_TC001(Hex *encode, Hex *serial, int ret)
{
    HITLS_X509_ExtAki aki = {0};
    HITLS_X509_Ext issueExt = {0};
    HITLS_X509_Ext subjectExt = {0};
    uint8_t ski[] = {0x04, 0x02, 0x00, 0x80};
    HITLS_X509_ExtEntry skiEntry = {BSL_CID_CE_SUBJECTKEYIDENTIFIER, {0}, false, {0, sizeof(ski), ski}};
    HITLS_X509_ExtEntry akiEntry = {BSL_CID_CE_AUTHORITYKEYIDENTIFIER, {0}, false,
        {0, encode->len, encode->x}};
    BSL_ASN1_TemplateItem item = {BSL_ASN1_TAG_INTEGER, 0, 0};
    BSL_ASN1_Template templ = {&item, 1};
    BSL_ASN1_Buffer serialNum = {0};
    uint8_t *temp = serial->x;
    uint32_t tempLen = serial->len;

    TestMemInit();
    ASSERT_EQ(BSL_ASN1_DecodeTemplate(&templ, NULL, &temp, &tempLen, &serialNum, 1), 0);
    ASSERT_EQ(HITLS_X509_ParseAuthorityKeyId(&akiEntry, &aki), 0);
    HITLS_X509_GeneralName *name = BSL_LIST_GET_FIRST(aki.issuerName);
    ASSERT_NE(name, NULL);
    issueExt.extList = BSL_LIST_New(sizeof(HITLS_X509_ExtEntry));
    subjectExt.extList = BSL_LIST_New(sizeof(HITLS_X509_ExtEntry));
    ASSERT_NE(issueExt.extList, NULL);
    ASSERT_NE(subjectExt.extList, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(issueExt.extList, &skiEntry, BSL_LIST_POS_END), 0);
    ASSERT_EQ(BSL_LIST_AddElement(subjectExt.extList, &akiEntry, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_CheckAki(&issueExt, &subjectExt, (BslList *)name->value.data, &serialNum), ret);

EXIT:
    BSL_LIST_FreeWithoutData(issueExt.extList);
    BSL_LIST_FreeWithoutData(subjectExt.extList);
    HITLS_X509_ClearAuthorityKeyId(&aki);
}
/* END_CASE */

/**
 * @test SDV_X509_AKI_CERT_CHAIN_TC001
 * @brief Check AKI serial normalization, chain building and signature verification with sanitized certificates.
 */
/* BEGIN_CASE */
void SDV_X509_AKI_CERT_CHAIN_TC001(char *caPath, char *serverPath)
{
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_Cert *server = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_ExtAki aki = {0};
    int64_t verifyTime = 1893456000; /* 2030-01-01 UTC */
    uint32_t securityBits = 80; /* Fixtures retain the original RSA-1024 key size. */

    TestMemInit();
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, caPath, &ca), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, serverPath, &server), HITLS_PKI_SUCCESS);
    ASSERT_EQ(ca->tbs.serialNum.len, 16);
    ASSERT_EQ(ca->tbs.serialNum.buff[0], 0x80);
    ASSERT_EQ(HITLS_X509_CertCtrl(server, HITLS_X509_EXT_GET_AKI, &aki, sizeof(aki)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(aki.serialNum.dataLen, ca->tbs.serialNum.len);
    ASSERT_COMPARE("AKI serial", aki.serialNum.data, aki.serialNum.dataLen,
        ca->tbs.serialNum.buff, ca->tbs.serialNum.len);
    ASSERT_TRUE(HITLS_X509_CheckIssued(ca, server));
    store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &securityBits, sizeof(securityBits)), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, ca, sizeof(*ca)), 0);
    ASSERT_EQ(HITLS_X509_CertChainBuild(store, true, server, &chain), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(chain), 2);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_ClearAuthorityKeyId(&aki);
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_CertFree(server);
    HITLS_X509_CertFree(ca);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_ParseSan_TC001(Hex *encode, int ret, int gnNameCnt, int gnType1, int gnType2, Hex *rfc822, Hex *dnType,
                                 Hex *dnValue)
{
    HITLS_X509_ExtSan san = {0};
    HITLS_X509_ExtEntry entry = {BSL_CID_CE_SUBJECTALTNAME, {0}, true, {0, encode->len, encode->x}};
    HITLS_X509_GeneralName *gnName = NULL;
    BslList *dirNameList = NULL;
    HITLS_X509_NameNode *dirName = NULL;

    TestMemInit();
    ASSERT_EQ(HITLS_X509_ParseSubjectAltName(&entry, &san), ret);
    if (ret == 0) {
        ASSERT_EQ(san.critical, entry.critical);
        ASSERT_EQ(BSL_LIST_COUNT(san.names), gnNameCnt);

        gnName = BSL_LIST_GET_FIRST(san.names);
        ASSERT_EQ(gnName->type, gnType1);
        ASSERT_COMPARE("gnName 1", rfc822->x, rfc822->len, gnName->value.data, gnName->value.dataLen);

        gnName = BSL_LIST_GET_NEXT(san.names);
        ASSERT_EQ(gnName->type, gnType2);
        dirNameList = (BslList *)gnName->value.data;
        ASSERT_EQ(BSL_LIST_COUNT(dirNameList), 1 + 1); // layer 1 and layer 2
        dirName = BSL_LIST_GET_FIRST(dirNameList);     // layer 1
        dirName = BSL_LIST_GET_NEXT(dirNameList);      // layer 2
        ASSERT_COMPARE("dnname type", dirName->nameType.buff, dirName->nameType.len, dnType->x, dnType->len);
        ASSERT_COMPARE("dnname value", dirName->nameValue.buff, dirName->nameValue.len, dnValue->x, dnValue->len);
        ASSERT_TRUE(TestIsErrStackEmpty());
    }

EXIT:
    HITLS_X509_ClearSubjectAltName(&san);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_GetSki_TC001(Hex *encode, int ret, int critical, Hex *kid)
{
    TestMemInit();

    BSL_ASN1_Buffer asnExt = {BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED, encode->len, encode->x};
    bool getIsExist;
    HITLS_X509_ExtSki ski = {0};

    HITLS_X509_Ext *ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_NE(ext, NULL);
    ASSERT_EQ(HITLS_X509_ParseExt(&asnExt, ext), 0);

    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_CHECK_SKI, &getIsExist, sizeof(bool)), 0);
    ASSERT_EQ(getIsExist, ret == HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_GET_SKI, &ski, sizeof(HITLS_X509_ExtSki)), ret);
    ASSERT_EQ(ski.critical, critical);
    ASSERT_COMPARE("Get ski", ski.kid.data, ski.kid.dataLen, kid->x, kid->len);

EXIT:
    HITLS_X509_ExtFree(ext);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_ExtParamCheck_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    ASSERT_EQ(HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CERT), NULL);
    ASSERT_EQ(HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CRL), NULL);
    HITLS_X509_Ext *ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_NE(ext, NULL);
    HITLS_X509_ExtFree(ext);
EXIT:
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_SIGN_Api_TC001(void)
{
    CRYPT_EAL_PkeyCtx *prvKey = NULL;
    uint8_t obj = 1;
    TestMemInit();
    prvKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    ASSERT_NE(prvKey, NULL);

    ASSERT_EQ(HITLS_X509_Sign(CRYPT_MD_SHA3_384, prvKey, NULL, &obj, TestSignCb), HITLS_X509_ERR_HASHID);

    ASSERT_EQ(HITLS_X509_Sign(CRYPT_MD_SHA384, prvKey, NULL, &obj, TestSignCb), BSL_MALLOC_FAIL);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(prvKey);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_SIGN_Func_TC001(char *keyPath, int keyFormat, int keyType, int mdId, int pad, int hashId, int mgfId,
    int saltLen, int ret)
{
    CRYPT_EAL_PkeyCtx *prvKey = NULL;
    HITLS_X509_SignAlgParam algParam = {0};
    HITLS_X509_SignAlgParam *algParamPtr = NULL;
    uint8_t obj = 1;
    if (pad == 0) {
        algParamPtr = NULL;
    } else if (pad == CRYPT_EMSA_PSS) {
        algParam.algId = BSL_CID_RSASSAPSS;
        algParam.rsaPss.mdId = hashId;
        algParam.rsaPss.mgfId = mgfId;
        algParam.rsaPss.saltLen = saltLen;
        algParamPtr = &algParam;
    }

    TestMemInit();
    TestRandInit();
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(keyFormat, keyType, keyPath, NULL, 0, &prvKey), 0);

    ASSERT_EQ(HITLS_X509_Sign(mdId, prvKey, algParamPtr, &obj, TestSignCb), ret);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(prvKey);
    TestRandDeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_SIGN_Func_TC002(void)
{
    CRYPT_EAL_PkeyCtx *prvKey = NULL;
    HITLS_X509_SignAlgParam algParam = {0};
    uint8_t obj = 1;
    int32_t pad = CRYPT_EMSA_PKCSV15;
    CRYPT_EAL_PkeyPara para = {0};
    uint8_t e[] = {1, 0, 1};
    para.id = CRYPT_PKEY_RSA;
    para.para.rsaPara.e = e;
    para.para.rsaPara.eLen = 3;
    para.para.rsaPara.bits = 1024;

    TestMemInit();
    TestRandInit();
    prvKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    ASSERT_NE(prvKey, NULL);

    ASSERT_EQ(CRYPT_EAL_PkeySetPara(prvKey, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(prvKey), 0);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_SET_RSA_PADDING, &pad, sizeof(pad)), 0);

    ASSERT_EQ(HITLS_X509_Sign(CRYPT_MD_SHA224, prvKey, NULL, &obj, TestSignCb), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_EQ(HITLS_X509_Sign(CRYPT_MD_SHA224, prvKey, &algParam, &obj, TestSignCb), HITLS_X509_ERR_SIGN_PARAM);
    TestErrClear();

    pad = CRYPT_EMSA_PSS;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_SET_RSA_PADDING, &pad, sizeof(pad)), 0);
    ASSERT_EQ(HITLS_X509_Sign(CRYPT_MD_SHA224, prvKey, NULL, &obj, TestSignCb), 0);

    CRYPT_RSA_PssPara pssPara = {1, CRYPT_MD_SHA256, CRYPT_MD_SHA256};
    BSL_Param pssParam[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &pssPara.mdId, sizeof(pssPara.mdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &pssPara.mgfId, sizeof(pssPara.mgfId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &pssPara.saltLen, sizeof(pssPara.saltLen), 0},
        BSL_PARAM_END};
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_EQ(HITLS_X509_Sign(CRYPT_MD_SHA224, prvKey, NULL, &obj, TestSignCb), HITLS_X509_ERR_MD_NOT_MATCH);

    ASSERT_EQ(HITLS_X509_Sign(CRYPT_MD_SHA256, prvKey, NULL, &obj, TestSignCb), 0);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(prvKey);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_X509_SIGN_PQC_STATE_ISOLATION_TC001
 * @title  X.509 PQC signing uses an isolated profile-bound, empty-context key.
 * @brief  Pollute the caller key with a non-empty context and mutable prehash
 *         mode, plus μ-message mode for ML-DSA, then verify that HITLS_X509_Sign
 *         preserves the exact Pure/Hash profile while clearing per-operation
 *         state. Pure SLH-DSA ignores the requested mdId.
 * @expect The X.509 signature verifies only with a normalized duplicate.
 */
/* BEGIN_CASE */
void SDV_X509_SIGN_PQC_STATE_ISOLATION_TC001(int algId, int paraId, int mdId, int isProvider)
{
#if !defined(HITLS_CRYPTO_MLDSA) && !defined(HITLS_CRYPTO_SLH_DSA) && !defined(HITLS_CRYPTO_COMPOSITE)
    (void)algId;
    (void)paraId;
    (void)mdId;
    (void)isProvider;
    SKIP_TEST();
#else
#if !defined(HITLS_CRYPTO_MLDSA)
    if (algId == CRYPT_PKEY_ML_DSA) {
        SKIP_TEST();
    }
#endif
#if !defined(HITLS_CRYPTO_SLH_DSA)
    if (algId == CRYPT_PKEY_SLH_DSA) {
        SKIP_TEST();
    }
#endif
#if !defined(HITLS_CRYPTO_COMPOSITE) || !defined(HITLS_CRYPTO_ECDSA)
    if (algId == CRYPT_PKEY_COMPOSITE) {
        SKIP_TEST();
    }
#endif
#ifndef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        SKIP_TEST();
    }
#endif
    CRYPT_EAL_PkeyCtx *prvKey = NULL;
    CRYPT_EAL_PkeyCtx *pureKey = NULL;
    uint8_t context[] = {0x01, 0x02, 0x03};
    int32_t enabled = 1;
    int32_t disabled = 0;
    X509PqcSignResult result = {.message = 0x5a};

    TestMemInit();
    TestRandInit();
#ifdef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        prvKey = CRYPT_EAL_ProviderPkeyNewCtx(NULL, algId, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default");
    } else
#else
    if (isProvider != 0) {
        SKIP_TEST();
    } else
#endif
    {
        prvKey = CRYPT_EAL_PkeyNewCtx(algId);
    }
    ASSERT_NE(prvKey, NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(prvKey, paraId), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_SET_CTX_INFO, context, sizeof(context)), CRYPT_SUCCESS);
    int32_t fixedMdId = BSL_CID_UNKNOWN;
    ASSERT_EQ(OBJ_GetHashIdFromSignId((BslCid)paraId, &fixedMdId), BSL_SUCCESS);
    if (fixedMdId == BSL_CID_UNKNOWN) {
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_SET_PREHASH_MODE, &enabled, sizeof(enabled)), CRYPT_SUCCESS);
    }
#ifdef HITLS_CRYPTO_MLDSA
    if (algId == CRYPT_PKEY_ML_DSA) {
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_SET_MLDSA_MUMSG_FLAG, &enabled, sizeof(enabled)),
            CRYPT_SUCCESS);
    }
#endif

    if (algId == CRYPT_PKEY_SLH_DSA && fixedMdId != BSL_CID_UNKNOWN) {
        int32_t wrongMdId = mdId == CRYPT_MD_SHA256 ? CRYPT_MD_SHA512 : CRYPT_MD_SHA256;
        ASSERT_EQ(HITLS_X509_Sign(wrongMdId, prvKey, NULL, &result, TestPqcSignCb), HITLS_X509_ERR_MD_NOT_MATCH);
        TestErrClear();
    }
    ASSERT_EQ(HITLS_X509_Sign(mdId, prvKey, NULL, &result, TestPqcSignCb), HITLS_PKI_SUCCESS);
    ASSERT_EQ(result.signAlgId, paraId);

    pureKey = CRYPT_EAL_PkeyDupCtx(prvKey);
    ASSERT_NE(pureKey, NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pureKey, CRYPT_CTRL_SET_CTX_INFO, NULL, 0), CRYPT_SUCCESS);
    if (fixedMdId == BSL_CID_UNKNOWN) {
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pureKey, CRYPT_CTRL_SET_PREHASH_MODE, &disabled, sizeof(disabled)), CRYPT_SUCCESS);
    }
#ifdef HITLS_CRYPTO_MLDSA
    if (algId == CRYPT_PKEY_ML_DSA) {
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pureKey, CRYPT_CTRL_SET_MLDSA_MUMSG_FLAG, &disabled, sizeof(disabled)),
            CRYPT_SUCCESS);
    }
#endif
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(pureKey, mdId, &result.message, sizeof(result.message), result.signature,
        result.signatureLen),
        CRYPT_SUCCESS);
    HITLS_X509_Asn1AlgId verifyAlg = {.algId = (BslCid)result.signAlgId};
    BSL_ASN1_BitString x509Signature = {
        .buff = result.signature, .len = result.signatureLen, .unusedBits = 0};
    ASSERT_EQ(HITLS_X509_CheckSignature(prvKey, &result.message, sizeof(result.message), &verifyAlg, &x509Signature),
        CRYPT_SUCCESS);
    ASSERT_NE(CRYPT_EAL_PkeyVerify(prvKey, mdId, &result.message, sizeof(result.message), result.signature,
        result.signatureLen),
        CRYPT_SUCCESS);
    TestErrClear();

EXIT:
    BSL_SAL_FREE(result.signature);
    CRYPT_EAL_PkeyFreeCtx(pureKey);
    CRYPT_EAL_PkeyFreeCtx(prvKey);
    TestRandDeInit();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_PrintCtrl_TC001(void)
{
    TestMemInit();

    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_BufferMethod());
    ASSERT_NE(uio, NULL);
    uint32_t flag = 0;
    BslList list = {0};

    ASSERT_EQ(HITLS_PKI_PrintCtrl(0xff, NULL, 0, NULL), HITLS_X509_ERR_INVALID_PARAM);

    ASSERT_EQ(HITLS_PKI_PrintCtrl(HITLS_PKI_SET_PRINT_FLAG, NULL, 0, NULL), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_PKI_PrintCtrl(HITLS_PKI_SET_PRINT_FLAG, &flag, 0, NULL), HITLS_X509_ERR_INVALID_PARAM);

    ASSERT_EQ(HITLS_PKI_PrintCtrl(HITLS_PKI_PRINT_DNNAME, NULL, sizeof(BslList), uio), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_PKI_PrintCtrl(HITLS_PKI_PRINT_DNNAME, &list, sizeof(BslList), NULL), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_PKI_PrintCtrl(HITLS_PKI_PRINT_DNNAME, &list, 0, uio), HITLS_X509_ERR_INVALID_PARAM);

EXIT:
    BSL_UIO_Free(uio);
    return;
}
/* END_CASE */

static int32_t ReadFile(const char *filePath, uint8_t *buff, uint32_t buffLen, uint32_t *outLen)
{
    FILE *fp = NULL;
    int32_t ret = -1;

    fp = fopen(filePath, "rb");
    if (fp == NULL) {
        return ret;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        goto EXIT;
    }
    long fileSize = ftell(fp);
    if (fileSize < 0 || (uint32_t)fileSize > buffLen) {
        goto EXIT;
    }
    rewind(fp);
    size_t readSize = fread(buff, 1, fileSize, fp);
    if (readSize != (size_t)fileSize) {
        goto EXIT;
    }
    *outLen = (uint32_t)fileSize;
    ret = 0;

EXIT:
    (void)fclose(fp);
    return ret;
}

static int32_t PrintBuffTest(int cmd, BSL_Buffer *data, char *log, Hex *expect, bool isExpectFile)
{
    int32_t ret = -1;
    uint8_t dnBuf[MAX_BUFF_SIZE * 2] = {};
    uint32_t dnBufLen = sizeof(dnBuf);
    uint8_t expectBuf[MAX_BUFF_SIZE * 2] = {};
    uint32_t expectBufLen = sizeof(expectBuf);
    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_MemMethod());
    ASSERT_NE(uio, NULL);
    ASSERT_EQ(HITLS_PKI_PrintCtrl(cmd, data->data, data->dataLen, uio),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_UIO_Read(uio, dnBuf, sizeof(dnBuf), &dnBufLen), 0);
    if (isExpectFile) {
        ASSERT_EQ(ReadFile((char *)expect->x, expectBuf, sizeof(expectBuf), &expectBufLen), 0);
        ASSERT_COMPARE(log, expectBuf, expectBufLen, dnBuf, dnBufLen - 1); // Ignore line break differences
    } else {
        ASSERT_COMPARE(log, expect->x, expect->len, dnBuf, dnBufLen - 1);  // Ignore line break differences
    }
    ret = 0;
EXIT:
    BSL_UIO_Free(uio);
    return ret;
}

/* BEGIN_CASE */
void SDV_HITLS_X509_PrintDn_TC002(char *certPath, int format, int printFlag, char *expect, Hex *multiExpect)
{
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    BslList *rawIssuer = NULL;
    Hex expectName = {};
    if (printFlag == HITLS_PKI_PRINT_DN_MULTILINE) {
        expectName.x = multiExpect->x;
        expectName.len = multiExpect->len;
    } else {
        expectName.x = (uint8_t *)expect;
        expectName.len = strlen(expect);
    }
    ASSERT_EQ(HITLS_X509_CertParseFile(format, certPath, &cert), HITLS_PKI_SUCCESS);
    ASSERT_NE(cert, NULL);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ISSUER_DN, &rawIssuer, sizeof(BslList *)), HITLS_PKI_SUCCESS);
    BSL_Buffer data = {(uint8_t *)rawIssuer, sizeof(BslList)};
    ASSERT_EQ(HITLS_PKI_PrintCtrl(HITLS_PKI_SET_PRINT_FLAG, &printFlag, sizeof(int), NULL), HITLS_PKI_SUCCESS);
    ASSERT_EQ(PrintBuffTest(HITLS_PKI_PRINT_DNNAME, &data, "Print Distinguish name", &expectName, false), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/**
 * @test SDV_HITLS_X509_DN_STR_MULTI_THREAD_TC001
 * @title Concurrent issuer DN string query test
 * @brief
 *    1. Parse the certificate and prepare the expected issuer DN string.
 *    2. Create two threads and concurrently call `HITLS_X509_CertCtrl` with
 *       `HITLS_X509_GET_ISSUER_DN_STR` on the same certificate object.
 *    3. Repeat the query 200 times in each thread and verify that every returned
 *       DN string matches the expected content and length.
 *    4. Wait for all threads to exit and verify that all thread results are successful
 *       and the error stack remains empty.
 * @expect
 *    1. Certificate parsing succeeds.
 *    2. Concurrent issuer DN string queries succeed.
 *    3. All returned DN strings are stable and consistent with the expected issuer DN.
 *    4. All threads return `HITLS_PKI_SUCCESS` and no unexpected error is left in the stack.
 */
/* BEGIN_CASE */
void SDV_HITLS_X509_DN_STR_MULTI_THREAD_TC001(void)
{
    HITLS_X509_Cert *cert = NULL;
    pthread_t thrd[2] = {0};
    X509DnThreadArg arg[2];
    X509DnThreadArg initArg[2] = {
        {NULL, "C=CN,ST=open,L=xian,O=openhitls,OU=asn1,CN=ca.asn1.com", BSL_INTERNAL_EXCEPTION},
        {NULL, "C=CN,ST=open,L=xian,O=openhitls,OU=asn1,CN=ca.asn1.com", BSL_INTERNAL_EXCEPTION}
    };

    TestMemInit();
    BSL_GLOBAL_Init();
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/asn1/nist384ca.crt", &cert), HITLS_PKI_SUCCESS);
    ASSERT_NE(cert, NULL);

    (void)memcpy(arg, initArg, sizeof(initArg));
    for (uint32_t i = 0; i < sizeof(arg) / sizeof(arg[0]); i++) {
        arg[i].cert = cert;
        ASSERT_TRUE(pthread_create(&thrd[i], NULL, (void *)X509DnStringThread, &arg[i]) == 0);
    }
    for (uint32_t i = 0; i < sizeof(thrd) / sizeof(thrd[0]); i++) {
        pthread_join(thrd[i], NULL);
        ASSERT_EQ(arg[i].result, HITLS_PKI_SUCCESS);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test SDV_HITLS_X509_DN_STR_MIXED_MULTI_THREAD_TC001
 * @title Concurrent mixed subject and issuer DN string query test
 * @brief
 *    1. Parse the certificate and obtain the expected subject DN string and issuer DN string.
 *    2. Create four threads and concurrently query `HITLS_X509_GET_SUBJECT_DN_STR`
 *       and `HITLS_X509_GET_ISSUER_DN_STR` on the same certificate object.
 *    3. Repeat the query 200 times in each thread and verify that the returned
 *       DN string content and length always match the corresponding expected value.
 *    4. Wait for all threads to finish and verify that all thread results are successful
 *       and the error stack remains empty.
 * @expect
 *    1. Certificate parsing succeeds and both expected DN strings are obtained successfully.
 *    2. Mixed concurrent subject/issuer DN string queries succeed.
 *    3. All returned DN strings are stable and consistent with their expected subject or issuer DN.
 *    4. All threads return `HITLS_PKI_SUCCESS` and no unexpected error is left in the stack.
 */
/* BEGIN_CASE */
void SDV_HITLS_X509_DN_STR_MIXED_MULTI_THREAD_TC001(void)
{
    HITLS_X509_Cert *cert = NULL;
    pthread_t thrd[4] = {0};
    X509DnCtrlThreadArg arg[4];
    BSL_Buffer subjectDn = {0};
    BSL_Buffer issuerDn = {0};

    TestMemInit();
    BSL_GLOBAL_Init();
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/chain/certVer/certVer_leaf.pem", &cert),
        HITLS_PKI_SUCCESS);
    ASSERT_NE(cert, NULL);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_SUBJECT_DN_STR, &subjectDn, sizeof(BSL_Buffer)),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ISSUER_DN_STR, &issuerDn, sizeof(BSL_Buffer)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE(subjectDn.data != NULL);
    ASSERT_TRUE(issuerDn.data != NULL);

    X509DnCtrlThreadArg initArg[4] = {
        {cert, HITLS_X509_GET_SUBJECT_DN_STR, (const char *)subjectDn.data, subjectDn.dataLen, BSL_INTERNAL_EXCEPTION},
        {cert, HITLS_X509_GET_ISSUER_DN_STR, (const char *)issuerDn.data, issuerDn.dataLen, BSL_INTERNAL_EXCEPTION},
        {cert, HITLS_X509_GET_SUBJECT_DN_STR, (const char *)subjectDn.data, subjectDn.dataLen, BSL_INTERNAL_EXCEPTION},
        {cert, HITLS_X509_GET_ISSUER_DN_STR, (const char *)issuerDn.data, issuerDn.dataLen, BSL_INTERNAL_EXCEPTION}
    };
    (void)memcpy(arg, initArg, sizeof(initArg));
    for (uint32_t i = 0; i < sizeof(thrd) / sizeof(thrd[0]); i++) {
        ASSERT_TRUE(pthread_create(&thrd[i], NULL, (void *)X509DnCtrlThread, &arg[i]) == 0);
    }
    for (uint32_t i = 0; i < sizeof(thrd) / sizeof(thrd[0]); i++) {
        pthread_join(thrd[i], NULL);
        ASSERT_EQ(arg[i].result, HITLS_PKI_SUCCESS);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_SAL_FREE(subjectDn.data);
    BSL_SAL_FREE(issuerDn.data);
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test SDV_HITLS_X509_CANON_NAME_MULTI_THREAD_TC001
 * @title Concurrent canonical name encoding test
 * @brief
 *    1. Parse the certificate, obtain the issuer DN list, and set a non-default current node.
 *    2. Encode the issuer DN list once to obtain the expected canonical DER result.
 *    3. Create four threads and concurrently call `HITLS_X509_EncodeCanonNameList`
 *       on the same DN list object.
 *    4. Repeat the encoding 200 times in each thread and verify that the returned
 *       DER content and length always match the expected value and that the list
 *       current pointer is not changed.
 *    5. Wait for all threads to finish and verify that all thread results are successful
 *       and the error stack remains empty.
 * @expect
 *    1. Certificate parsing and issuer DN list acquisition succeed.
 *    2. The expected canonical name DER is encoded successfully.
 *    3. Concurrent canonical name encoding succeeds.
 *    4. All returned DER buffers are stable and consistent with the expected result,
 *       and the DN list current pointer remains unchanged.
 *    5. All threads return `HITLS_PKI_SUCCESS` and no unexpected error is left in the stack.
 */
/* BEGIN_CASE */
void SDV_HITLS_X509_CANON_NAME_MULTI_THREAD_TC001(void)
{
    HITLS_X509_Cert *cert = NULL;
    BslList *issuerName = NULL;
    BSL_ASN1_Buffer canonName = {0};
    pthread_t thrd[4] = {0};
    X509CanonNameThreadArg arg[4];

    TestMemInit();
    BSL_GLOBAL_Init();
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, "../testdata/cert/asn1/nist384ca.crt", &cert), HITLS_PKI_SUCCESS);
    ASSERT_NE(cert, NULL);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ISSUER_DN, &issuerName, sizeof(BslList *)), HITLS_PKI_SUCCESS);
    ASSERT_NE(issuerName, NULL);

    BslListNode *expectCurr = BSL_LIST_GetNextNode(issuerName, BSL_LIST_FirstNode(issuerName));
    ASSERT_NE(expectCurr, NULL);
    issuerName->curr = expectCurr;

    ASSERT_EQ(HITLS_X509_EncodeCanonNameList(issuerName, &canonName), HITLS_PKI_SUCCESS);
    ASSERT_NE(canonName.buff, NULL);
    ASSERT_TRUE(issuerName->curr == expectCurr);

    X509CanonNameThreadArg initArg[4] = {
        {issuerName, canonName.buff, canonName.len, expectCurr, BSL_INTERNAL_EXCEPTION},
        {issuerName, canonName.buff, canonName.len, expectCurr, BSL_INTERNAL_EXCEPTION},
        {issuerName, canonName.buff, canonName.len, expectCurr, BSL_INTERNAL_EXCEPTION},
        {issuerName, canonName.buff, canonName.len, expectCurr, BSL_INTERNAL_EXCEPTION}
    };
    (void)memcpy(arg, initArg, sizeof(initArg));
    for (uint32_t i = 0; i < sizeof(thrd) / sizeof(thrd[0]); i++) {
        ASSERT_TRUE(pthread_create(&thrd[i], NULL, (void *)X509CanonNameThread, &arg[i]) == 0);
    }
    for (uint32_t i = 0; i < sizeof(thrd) / sizeof(thrd[0]); i++) {
        pthread_join(thrd[i], NULL);
        ASSERT_EQ(arg[i].result, HITLS_PKI_SUCCESS);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_SAL_Free(canonName.buff);
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_CRYPT_EAL_DecodeBuffKey_Ex_TC001(void)
{
#ifndef HITLS_CRYPTO_PROVIDER
    SKIP_TEST();
#else
    TestMemInit();
    BSL_GLOBAL_Init();

    CRYPT_EAL_PkeyCtx *key = NULL;
    BSL_Buffer encode = {0};
    BSL_Buffer pwd = {0};
    uint8_t data[10] = {0};
    uint8_t pwdData[10] = {0};

    // Test NULL parameters
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PUBKEY_RSA", NULL, NULL, NULL),
        CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PUBKEY_RSA", &encode, NULL, NULL),
        CRYPT_INVALID_ARG);

    // Test invalid encode buffer
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PUBKEY_RSA", &encode, &pwd, &key),
        CRYPT_INVALID_ARG);
    encode.data = data;
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PUBKEY_RSA", &encode, &pwd, &key),
        CRYPT_INVALID_ARG);

    // Test invalid format
    encode.dataLen = sizeof(data);
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "UNKNOWN_FORMAT", "PUBKEY_RSA", &encode, &pwd, &key),
        CRYPT_DECODE_ERR_NO_USABLE_DECODER);

    // Test invalid type
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "UNKNOWN_TYPE", &encode, &pwd, &key),
        CRYPT_DECODE_ERR_NO_USABLE_DECODER);

    // Test invalid password buffer for encrypted private key
    pwd.data = pwdData;
    pwd.dataLen = PWD_MAX_LEN + 1;
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PRIKEY_PKCS8_ENCRYPT",
        &encode, &pwd, &key), CRYPT_INVALID_ARG);

    // Test NULL password data with non-zero length
    pwd.data = NULL;
    pwd.dataLen = 10;
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PRIKEY_PKCS8_ENCRYPT",
        &encode, &pwd, &key), CRYPT_INVALID_ARG);

EXIT:
    BSL_GLOBAL_DeInit();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_CRYPT_EAL_DecodeFileKey_Ex_TC001(void)
{
#ifndef HITLS_CRYPTO_PROVIDER
    SKIP_TEST();
#else
    TestMemInit();
    BSL_GLOBAL_Init();

    CRYPT_EAL_PkeyCtx *key = NULL;
    BSL_Buffer pwd = {0};
    uint8_t pwdData[10] = {0};

    // Test NULL parameters
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, CRYPT_PKEY_RSA, "ASN1", "PUBKEY_RSA", NULL, NULL, NULL),
        CRYPT_INVALID_ARG);

    // Test invalid path
    char longPath[PATH_MAX_LEN + 2] = {0};
    memset(longPath, 'a', PATH_MAX_LEN + 1);
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, CRYPT_PKEY_RSA, "ASN1", "PUBKEY_RSA", longPath, &pwd, &key),
        CRYPT_INVALID_ARG);

    // Test invalid format
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, CRYPT_PKEY_RSA, "UNKNOWN_FORMAT", "PUBKEY_RSA",
        "../testdata/cert/asn1/rsa2048pub_pkcs1.der", &pwd, &key), CRYPT_DECODE_NO_SUPPORT_FORMAT);

    // Test invalid type
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, CRYPT_PKEY_RSA, "ASN1", "UNKNOWN_TYPE",
        "../testdata/cert/asn1/rsa2048pub_pkcs1.der", &pwd, &key), CRYPT_DECODE_NO_SUPPORT_TYPE);

    // Test invalid password buffer for encrypted private key
    pwd.data = pwdData;
    pwd.dataLen = PWD_MAX_LEN + 1;
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, CRYPT_PKEY_RSA, "ASN1", "PRIKEY_PKCS8_ENCRYPT",
        "../testdata/cert/asn1/prime256v1_pkcs8_enc.der", &pwd, &key), CRYPT_INVALID_ARG);

    // Test NULL password data with non-zero length
    pwd.data = NULL;
    pwd.dataLen = 10;
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, CRYPT_PKEY_ECDSA, "ASN1", "PRIKEY_PKCS8_ENCRYPT",
        "../testdata/cert/asn1/prime256v1_pkcs8_enc.der", &pwd, &key), CRYPT_INVALID_ARG);

    // Test inconsistent seed and private key
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, CRYPT_PKEY_ML_DSA, "PEM", "PRIKEY_PKCS8_UNENCRYPT",
        "../testdata/cert/asn1/mldsa-44-pri-key-both-inconsistent.key", &pwd, &key),
        CRYPT_MLDSA_PRVKEY_SEED_INCONSISTENT);
EXIT:
    BSL_GLOBAL_DeInit();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_PrintCert_TC001(char *certPath, int format, int printFlag, int brief, char *expectFile)
{
#if defined(HITLS_PKI_INFO_CRT) && defined(HITLS_PKI_X509_CRT)
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    Hex expect = { (uint8_t *)expectFile, 0 };
    int32_t cmd = brief == 1 ? HITLS_PKI_PRINT_CERT_BRIEF : HITLS_PKI_PRINT_CERT;
    BSL_Buffer data;

    ASSERT_EQ(HITLS_X509_CertParseFile(format, certPath, &cert), HITLS_PKI_SUCCESS);
    ASSERT_NE(cert, NULL);

    data.data = (uint8_t *)cert;
    data.dataLen = sizeof(HITLS_X509_Cert *);

    ASSERT_EQ(HITLS_PKI_PrintCtrl(HITLS_PKI_SET_PRINT_FLAG, &printFlag, sizeof(int), NULL), HITLS_PKI_SUCCESS);
    ASSERT_EQ(PrintBuffTest(cmd, &data, "Print cert", &expect, true), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
#else
    (void)certPath;
    (void)format;
    (void)brief;
    (void)expectFile;
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_X509_PrintCrl_TC001(char *certPath, int format, int printFlag, char *expectFile)
{
#if defined(HITLS_PKI_INFO_CRL) && defined(HITLS_PKI_X509_CRL)
    TestMemInit();
    HITLS_X509_Crl *crl = NULL;
    int32_t *version = NULL;
    Hex expect = { (uint8_t *)expectFile, 0};

    ASSERT_EQ(HITLS_X509_CrlParseFile(format, certPath, &crl), HITLS_PKI_SUCCESS);
    ASSERT_NE(crl, NULL);
    ASSERT_EQ(HITLS_X509_CrlCtrl(crl, HITLS_X509_GET_VERSION, &version, sizeof(int32_t)), HITLS_PKI_SUCCESS);
    BSL_Buffer data = {(uint8_t *)crl, sizeof(HITLS_X509_Crl *)};
    ASSERT_EQ(HITLS_PKI_PrintCtrl(HITLS_PKI_SET_PRINT_FLAG, &printFlag, sizeof(int), NULL), HITLS_PKI_SUCCESS);
    ASSERT_EQ(PrintBuffTest(HITLS_PKI_PRINT_CRL, &data, "Print crl file", &expect, true), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CrlFree(crl);
#else
    (void)certPath;
    (void)format;
    (void)printFlag;
    (void)expectFile;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test SDV_HITLS_MLKEM_PrivateKey_SeedFormat_TC001
 * @title Test ML-KEM private key decode/encode with seed-only format
 * @precon Prepare ML-KEM-512/768/1024 private keys in seed-only format
 *         (Appendix C.1.1.1, C.1.2.1, C.1.3.1 from draft-ietf-lamps-kyber-certificates-11)
 * @brief
 *   1. Decode the private key from file (seed-only format)
 *   2. Encode the key back to buffer
 *   3. Compare encoded buffer with original file
 * @expect
 *   1. Decode should succeed
 *   2. Encode should succeed
 *   3. Encoded data should match original file exactly
 */
/* BEGIN_CASE */
void SDV_HITLS_MLKEM_PrivateKey_SeedFormat_TC001(int format, int type, char *path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    TestRandInit();
    CRYPT_EAL_PkeyCtx *key = NULL;
    BSL_Buffer encodeAsn1 = {0};
    uint8_t expectBuf[MAX_BUFF_SIZE * 2] = {};
    uint32_t expectBufLen = sizeof(expectBuf);

    // Decode seed-only private key (CRYPT_PRIKEY_MLKEM_SEED format)
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), CRYPT_SUCCESS);

    uint32_t dkFormat = CRYPT_ALGO_MLKEM_DK_FORMAT_SEED_ONLY;
    BSL_Param encodeParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_UINT32_PTR, &dkFormat, sizeof(dkFormat), 0},
        BSL_PARAM_END
    };

    // Encode back to buffer
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, encodeParam, format, type, &encodeAsn1), CRYPT_SUCCESS);

    // Compare with original file
    ASSERT_EQ(ReadFile(path, expectBuf, encodeAsn1.dataLen, &expectBufLen), 0);
    ASSERT_COMPARE("seed key ", encodeAsn1.data, encodeAsn1.dataLen, expectBuf, expectBufLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_FREE(encodeAsn1.data);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test SDV_HITLS_MLKEM_PKCS8_PrivateKey_CheckDep_TC001
 * @title Regression test for ML-KEM PKCS#8 private key decode through EAL private-key check
 * @precon Prepare a valid ML-KEM PKCS#8 private key.
 * @brief
 *   1. Decode the ML-KEM PKCS#8 private key through CRYPT_EAL_DecodeFileKey.
 *   2. Verify that the decoded key is an ML-KEM key.
 * @expect
 *   1. Decode succeeds. In builds with HITLS_CRYPTO_KEY_EPKI and HITLS_CRYPTO_MLKEM, the build configuration
 *      must provide the ML-KEM check method required by CRYPT_EAL_PkeyPrvCheck.
 *   2. The decoded key id is CRYPT_PKEY_ML_KEM.
 */
/* BEGIN_CASE */
void SDV_HITLS_MLKEM_PKCS8_PrivateKey_CheckDep_TC001(int format, int type, char *path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    TestRandInit();
    CRYPT_EAL_PkeyCtx *key = NULL;

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), CRYPT_SUCCESS);
    ASSERT_TRUE(key != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(key), CRYPT_PKEY_ML_KEM);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test SDV_HITLS_MLKEM_PrivateKey_ExpandedFormat_TC001
 * @title Test ML-KEM private key decode/encode with expanded-only format
 * @precon Prepare ML-KEM-512/768/1024 private keys in expanded-only format
 *         (Appendix C.1.1.2, C.1.2.2, C.1.3.2 from draft-ietf-lamps-kyber-certificates-11)
 * @brief
 *   1. Decode the private key from file (expanded-only format)
 *   2. Verify H(ek) check is performed (FIPS 203 Section 7.3)
 *   3. Encode the key back to buffer
 *   4. Compare encoded buffer with original file
 * @expect
 *   1. Decode should succeed with H(ek) validation
 *   2. Encode should succeed
 *   3. Encoded data should match original file exactly
 */
/* BEGIN_CASE */
void SDV_HITLS_MLKEM_PrivateKey_ExpandedFormat_TC001(int format, int type, char *path)
{
    TestMemInit();
    TestRandInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;
    BSL_Buffer encodeAsn1 = {0};
    uint8_t expectBuf[MAX_BUFF_SIZE * 2] = {};
    uint32_t expectBufLen = sizeof(expectBuf);

    // Decode expanded-only private key (CRYPT_PRIKEY_MLKEM_EXPANDED format)
    // This should trigger H(ek) validation per FIPS 203 Section 7.3
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), CRYPT_SUCCESS);

    uint32_t dkFormat = CRYPT_ALGO_MLKEM_DK_FORMAT_DK_ONLY;
    BSL_Param encodeParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_UINT32_PTR, &dkFormat, sizeof(dkFormat), 0},
        BSL_PARAM_END
    };

    // Encode back to buffer
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, encodeParam, format, type, &encodeAsn1), CRYPT_SUCCESS);

    // Compare with original file
    ASSERT_EQ(ReadFile(path, expectBuf, encodeAsn1.dataLen, &expectBufLen), 0);
    ASSERT_COMPARE("expanded key ", encodeAsn1.data, encodeAsn1.dataLen, expectBuf, expectBufLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_FREE(encodeAsn1.data);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test SDV_HITLS_MLKEM_PrivateKey_BothFormat_TC001
 * @title Test ML-KEM private key decode/encode with both seed and expanded key
 * @precon Prepare ML-KEM-512/768/1024 private keys with both seed and expandedKey
 *         (Appendix C.1.1.3, C.1.2.3, C.1.3.3 from draft-ietf-lamps-kyber-certificates-11)
 * @brief
 *   1. Decode the private key from file (both format)
 *   2. Verify seed consistency check is performed (Draft Section 8 SHOULD)
 *   3. Verify H(ek) check is performed (FIPS 203 Section 7.3)
 *   4. Encode the key back to buffer
 *   5. Compare encoded buffer with original file
 * @expect
 *   1. Decode should succeed with both seed and H(ek) validation
 *   2. Encode should succeed
 *   3. Encoded data should match original file exactly
 */
/* BEGIN_CASE */
void SDV_HITLS_MLKEM_PrivateKey_BothFormat_TC001(int format, int type, char *path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    TestRandInit();
    CRYPT_EAL_PkeyCtx *key = NULL;
    BSL_Buffer encodeAsn1 = {0};
    uint8_t expectBuf[MAX_BUFF_SIZE * 2] = {};
    uint32_t expectBufLen = sizeof(expectBuf);

    // Decode both format private key (CRYPT_PRIKEY_MLKEM_BOTH format)
    // This should trigger seed consistency check (memcmp validation)
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), CRYPT_SUCCESS);

    uint32_t dkFormat = CRYPT_ALGO_MLKEM_DK_FORMAT_BOTH;
    BSL_Param encodeParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_UINT32_PTR, &dkFormat, sizeof(dkFormat), 0},
        BSL_PARAM_END
    };

    // Encode back to buffer
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, encodeParam, format, type, &encodeAsn1), CRYPT_SUCCESS);

    // Compare with original file
    ASSERT_EQ(ReadFile(path, expectBuf, encodeAsn1.dataLen, &expectBufLen), 0);
    ASSERT_COMPARE("both format key ", encodeAsn1.data, encodeAsn1.dataLen, expectBuf, expectBufLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_FREE(encodeAsn1.data);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test SDV_HITLS_MLKEM_PrivateKey_InconsistentBoth_TC001
 * @title Test ML-KEM private key decode with inconsistent seed and expandedKey (NEGATIVE)
 * @precon Prepare bad private key with both seed and expandedKey where they don't match
 *         (Appendix C.4.1 Example 1 from draft-ietf-lamps-kyber-certificates-11)
 * @brief
 *   1. Attempt to decode private key with mismatched seed and expandedKey
 *   2. Verify seed consistency check detects the mismatch
 * @expect
 *   1. Decode should fail with CRYPT_MLKEM_SEED_EXPANDED_KEY_INCONSISTENT error
 *   2. Error indicates that seed-generated key doesn't match provided expandedKey
 */
/* BEGIN_CASE */
void SDV_HITLS_MLKEM_PrivateKey_InconsistentBoth_TC001(int format, int type, char *path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;

    // Attempt to decode inconsistent private key (seed != expandedKey)
    // Expected error: CRYPT_MLKEM_SEED_EXPANDED_KEY_INCONSISTENT
    int32_t ret = CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key);
    ASSERT_EQ(ret, CRYPT_MLKEM_SEED_EXPANDED_KEY_INCONSISTENT);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test SDV_HITLS_MLKEM_PrivateKey_MutatedHek_TC001
 * @title Test ML-KEM private key decode with mutated H(ek) (NEGATIVE)
 * @precon Prepare bad private key with corrupted H(ek) in expandedKey
 *         (Appendix C.4.1 Example 3 from draft-ietf-lamps-kyber-certificates-11)
 * @brief
 *   1. Attempt to decode private key with mutated H(ek)
 *   2. Verify H(ek) validation detects the corruption
 * @expect
 *   1. Decode should fail with CRYPT_MLKEM_INVALID_PRVKEY error
 *   2. Error indicates that computed H(ek) doesn't match stored H(ek)
 */
/* BEGIN_CASE */
void SDV_HITLS_MLKEM_PrivateKey_MutatedHek_TC001(int format, int type, char *path)
{
    TestMemInit();
    TestRandInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;

    // Attempt to decode private key with mutated H(ek)
    // Expected error: CRYPT_MLKEM_INVALID_PRVKEY
    int32_t ret = CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key);
    ASSERT_EQ(ret, CRYPT_MLKEM_INVALID_PRVKEY);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test SDV_HITLS_MLKEM_PrivateKey_InconsistentZ_TC001
 * @title Test ML-KEM private key decode with mismatched z value (NEGATIVE)
 * @precon Prepare bad private key where z in seed differs from z in expandedKey
 *         (Appendix C.4.1 Example 4 from draft-ietf-lamps-kyber-certificates-11)
 * @brief
 *   1. Attempt to decode private key with mismatched z (implicit rejection secret)
 *   2. Verify seed consistency check detects z mismatch
 * @expect
 *   1. Decode should fail with CRYPT_MLKEM_SEED_EXPANDED_KEY_INCONSISTENT error
 *   2. Even though public/private vectors match, z difference should be detected
 */
/* BEGIN_CASE */
void SDV_HITLS_MLKEM_PrivateKey_InconsistentZ_TC001(int format, int type, char *path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;

    // Attempt to decode private key with mismatched z value
    // Expected error: CRYPT_MLKEM_SEED_EXPANDED_KEY_INCONSISTENT
    int32_t ret = CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key);
    ASSERT_EQ(ret, CRYPT_MLKEM_SEED_EXPANDED_KEY_INCONSISTENT);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test SDV_HITLS_MLKEM_PrivateKey_MutatedS0_TC001
 * @title Test ML-KEM private key decode with mutated s_0 (NEGATIVE - pairwise check only)
 * @precon Prepare bad private key with corrupted s_0 but valid H(ek)
 *         (Appendix C.4.1 Example 2 from draft-ietf-lamps-kyber-certificates-11)
 * @brief
 *   1. Attempt to decode expanded-only private key with mutated s_0
 *   2. Verify H(ek) check passes (H(ek) is valid)
 *   3. Verify pairwise consistency check detects s_0 corruption
 * @expect
 *   1. Decode fails with CRYPT_MLKEM_INVALID_PRVKEY
 *   2. This demonstrates that H(ek) check alone cannot detect secret key corruption
 */
/* BEGIN_CASE */
void SDV_HITLS_MLKEM_PrivateKey_MutatedS0_TC001(int format, int type, char *path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;

    // Attempt to decode private key with mutated s_0
    int32_t ret = CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key);
    ASSERT_EQ(ret, CRYPT_MLKEM_INVALID_PRVKEY);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test SDV_HITLS_MLKEM_PublicKey_TC001
 * @title ML-KEM public key encoding and decoding test
 * @precon Prepare valid ML-KEM public key file
 * @brief
 *    1. Decode ML-KEM public key from file (PEM or DER format)
 *    2. Encode the public key back to buffer
 *    3. Compare encoded buffer with original file content
 * @expect
 *    1. Decoding should succeed
 *    2. Encoding should succeed
 *    3. Encoded content should exactly match the original file
 */
/* BEGIN_CASE */
void SDV_HITLS_MLKEM_PublicKey_TC001(int format, int type, char *path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;
    BSL_Buffer encodeAsn1 = {0};
    uint8_t expectBuf[MAX_BUFF_SIZE * 2] = {};
    uint32_t expectBufLen = sizeof(expectBuf);

    // Decode public key from file
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), CRYPT_SUCCESS);

    // Encode public key to buffer
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(key, NULL, format, type, &encodeAsn1), CRYPT_SUCCESS);

    // Read original file and compare
    ASSERT_EQ(ReadFile(path, expectBuf, encodeAsn1.dataLen, &expectBufLen), 0);
    ASSERT_COMPARE("public key ", encodeAsn1.data, encodeAsn1.dataLen, expectBuf, expectBufLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_FREE(encodeAsn1.data);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test SDV_HITLS_MLKEM_PrivateKey_GenerateEncode_TC001
 * @title ML-KEM private key generation and encoding test
 * @precon None
 * @brief
 *    1. Create ML-KEM key context and set parameters
 *    2. Generate new key pair
 *    3. Pass private key output format (seed-only/expanded-only/both) to the encoding interface
 *    4. Encode private key to buffer and file
 * @expect
 *    1. Key generation should succeed
 *    2. Format parameter should be accepted
 *    3. Encoding should succeed
 */
/* BEGIN_CASE */
void SDV_HITLS_MLKEM_PrivateKey_GenerateEncode_TC001(int mlkemType, int format, int type, int dkFormat, char* path)
{
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    BSL_Buffer encodeAsn1 = {0};
    CRYPT_EAL_PkeyCtx *pkey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_KEM);
    ASSERT_NE(pkey, NULL);

    // Set ML-KEM parameter (512/768/1024)
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(pkey, mlkemType), CRYPT_SUCCESS);

    // Generate key pair
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);

    BSL_Param encodeParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_UINT32_PTR, &dkFormat, sizeof(dkFormat), 0},
        BSL_PARAM_END
    };

    // Encode to buffer
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(pkey, encodeParam, format, type, &encodeAsn1), CRYPT_SUCCESS);

    // Encode to file
    ASSERT_EQ(CRYPT_EAL_EncodeFileKeyEx(pkey, encodeParam, format, type, path), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    TestRandDeInit();
    BSL_SAL_FREE(encodeAsn1.data);
    CRYPT_EAL_PkeyFreeCtx(pkey);
    remove(path);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_MLDSA_PQCCert_TC001(int format, int type, char *path, int key_format)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;
    BSL_Buffer encodeAsn1 = {0};
    uint32_t outputFormats[] = {(uint32_t)key_format};
    BSL_Param encodeParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_UINT32_PTR, outputFormats, sizeof(outputFormats), 0},
        BSL_PARAM_END
    };
    uint8_t expectBuf[MAX_BUFF_SIZE * 2] = {};
    uint32_t expectBufLen = sizeof(expectBuf);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), CRYPT_SUCCESS);
    if (type == CRYPT_PRIKEY_PKCS8_UNENCRYPT) {
        ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, encodeParam, format, type, &encodeAsn1), CRYPT_SUCCESS);
    } else {
        ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(key, NULL, format, type, &encodeAsn1), CRYPT_SUCCESS);
    }

    ASSERT_EQ(ReadFile(path, expectBuf, encodeAsn1.dataLen, &expectBufLen), 0);
    ASSERT_COMPARE("key ", encodeAsn1.data, encodeAsn1.dataLen, expectBuf, expectBufLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_FREE(encodeAsn1.data);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_MLDSA_PQCCert_TC005(int format, int type, char *path, int use_default, int key_format, int err)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;
    BSL_Buffer encodeAsn1 = {0};
    uint32_t outputFormats[] = {(uint32_t)key_format};
    BSL_Param encodeParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_UINT32_PTR, outputFormats, sizeof(outputFormats), 0},
        BSL_PARAM_END
    };
    const BSL_Param *encodeParamPtr = use_default != 0 ? NULL : encodeParam;
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), CRYPT_SUCCESS);


    ASSERT_TRUE(TestIsErrStackEmpty());

    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, encodeParamPtr, format, type, &encodeAsn1), err);
EXIT:
    BSL_SAL_FREE(encodeAsn1.data);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_MLDSA_OUTPUT_FORMATS_TC001(char *priv_only_path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    CRYPT_EAL_PkeyCtx *key = NULL;
    CRYPT_EAL_PkeyCtx *privOnlyKey = NULL;
    BSL_Buffer defaultEncode = {0};
    BSL_Buffer seedOnlyEncode = {0};
    BSL_Buffer providerEncode = {0};
    BSL_Buffer providerPrivOnlyEncode = {0};
    BSL_Buffer providerBothEncode = {0};
    BSL_Buffer privOnlyEncode = {0};
    BSL_Buffer bothEncode = {0};
    BSL_Buffer privOnlyDefaultEncode = {0};
    BSL_Buffer failedEncode = {0};
    uint32_t multipleFormats[] = {
        CRYPT_ALGO_MLDSA_PRIV_FORMAT_SEED_ONLY,
        CRYPT_ALGO_MLDSA_PRIV_FORMAT_PRIV_ONLY,
    };
    uint32_t seedOnlyFormat = CRYPT_ALGO_MLDSA_PRIV_FORMAT_SEED_ONLY;
    uint32_t privOnlyFormat = CRYPT_ALGO_MLDSA_PRIV_FORMAT_PRIV_ONLY;
    uint32_t bothFormat = CRYPT_ALGO_MLDSA_PRIV_FORMAT_BOTH;
    uint32_t invalidFormat = (uint32_t)CRYPT_ALGO_MLDSA_PRIV_FORMAT_SEED_ONLY + 1u;
    BSL_Param multipleParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_UINT32_PTR, multipleFormats, sizeof(multipleFormats), 0},
        BSL_PARAM_END
    };
    BSL_Param emptyParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_UINT32_PTR, multipleFormats, 0, 0}, BSL_PARAM_END
    };
    BSL_Param seedOnlyParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_UINT32_PTR, &seedOnlyFormat, sizeof(seedOnlyFormat), 0},
        BSL_PARAM_END
    };
    BSL_Param privOnlyParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_UINT32_PTR, &privOnlyFormat, sizeof(privOnlyFormat), 0},
        BSL_PARAM_END
    };
    BSL_Param bothParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_UINT32_PTR, &bothFormat, sizeof(bothFormat), 0},
        BSL_PARAM_END
    };
    BSL_Param invalidParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_UINT32_PTR, &invalidFormat, sizeof(invalidFormat), 0},
        BSL_PARAM_END
    };
    BSL_Param invalidTypeParam[] = {
        {CRYPT_PARAM_ENCODE_OUTPUT_FORMATS, BSL_PARAM_TYPE_OCTETS, &bothFormat, sizeof(bothFormat), 0},
        BSL_PARAM_END
    };

    key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_DSA);
    ASSERT_NE(key, NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(key, CRYPT_MLDSA_TYPE_MLDSA_44), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(key), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(key, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &defaultEncode),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, seedOnlyParam, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        &seedOnlyEncode),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_ProviderEncodeBuffKeyEx(NULL, NULL, key, seedOnlyParam, "ASN1",
        "PRIKEY_PKCS8_UNENCRYPT",
        &providerEncode),
        CRYPT_SUCCESS);
    ASSERT_COMPARE("default seed-only", defaultEncode.data, defaultEncode.dataLen, seedOnlyEncode.data,
        seedOnlyEncode.dataLen);
    ASSERT_COMPARE("provider seed-only", providerEncode.data, providerEncode.dataLen, seedOnlyEncode.data,
        seedOnlyEncode.dataLen);

    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, privOnlyParam, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        &privOnlyEncode),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, bothParam, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        &bothEncode),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_ProviderEncodeBuffKeyEx(NULL, NULL, key, privOnlyParam, "ASN1",
        "PRIKEY_PKCS8_UNENCRYPT", &providerPrivOnlyEncode), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_ProviderEncodeBuffKeyEx(NULL, NULL, key, bothParam, "ASN1",
        "PRIKEY_PKCS8_UNENCRYPT", &providerBothEncode), CRYPT_SUCCESS);
    ASSERT_COMPARE("provider priv-only", providerPrivOnlyEncode.data, providerPrivOnlyEncode.dataLen,
        privOnlyEncode.data, privOnlyEncode.dataLen);
    ASSERT_COMPARE("provider both", providerBothEncode.data, providerBothEncode.dataLen, bothEncode.data,
        bothEncode.dataLen);
    ASSERT_NE(privOnlyEncode.dataLen, seedOnlyEncode.dataLen);
    ASSERT_NE(bothEncode.dataLen, seedOnlyEncode.dataLen);

    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, multipleParam, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        &failedEncode),
        CRYPT_MLDSA_PRVKEY_FORMAT_ERROR);
    TestErrClear();
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, emptyParam, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        &failedEncode),
        CRYPT_MLDSA_PRVKEY_FORMAT_ERROR);
    TestErrClear();
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, invalidParam, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        &failedEncode),
        CRYPT_MLDSA_PRVKEY_FORMAT_ERROR);
    TestErrClear();
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, invalidTypeParam, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        &failedEncode), CRYPT_MLDSA_PRVKEY_FORMAT_ERROR);
    TestErrClear();
    ASSERT_EQ(CRYPT_EAL_ProviderEncodeBuffKeyEx(NULL, NULL, key, multipleParam, "ASN1",
        "PRIKEY_PKCS8_UNENCRYPT", &failedEncode), CRYPT_MLDSA_PRVKEY_FORMAT_ERROR);
    TestErrClear();
    ASSERT_EQ(CRYPT_EAL_ProviderEncodeBuffKeyEx(NULL, NULL, key, emptyParam, "ASN1",
        "PRIKEY_PKCS8_UNENCRYPT", &failedEncode), CRYPT_MLDSA_PRVKEY_FORMAT_ERROR);
    TestErrClear();
    ASSERT_EQ(CRYPT_EAL_ProviderEncodeBuffKeyEx(NULL, NULL, key, invalidParam, "ASN1",
        "PRIKEY_PKCS8_UNENCRYPT", &failedEncode), CRYPT_MLDSA_PRVKEY_FORMAT_ERROR);
    TestErrClear();
    ASSERT_EQ(CRYPT_EAL_ProviderEncodeBuffKeyEx(NULL, NULL, key, invalidTypeParam, "ASN1",
        "PRIKEY_PKCS8_UNENCRYPT", &failedEncode), CRYPT_MLDSA_PRVKEY_FORMAT_ERROR);
    TestErrClear();

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_PEM, CRYPT_PRIKEY_PKCS8_UNENCRYPT, priv_only_path, NULL, 0,
        &privOnlyKey),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(privOnlyKey, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        &privOnlyDefaultEncode),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(privOnlyKey, privOnlyParam, BSL_FORMAT_ASN1,
        CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        &failedEncode),
        CRYPT_SUCCESS);
    ASSERT_COMPARE("default priv-only", privOnlyDefaultEncode.data, privOnlyDefaultEncode.dataLen, failedEncode.data,
        failedEncode.dataLen);
    BSL_SAL_FREE(failedEncode.data);
    failedEncode.dataLen = 0;
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(privOnlyKey, seedOnlyParam, BSL_FORMAT_ASN1,
        CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        &failedEncode),
        CRYPT_MLDSA_PRVKEY_FORMAT_ERROR);
    TestErrClear();
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(privOnlyKey, bothParam, BSL_FORMAT_ASN1,
        CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        &failedEncode),
        CRYPT_MLDSA_PRVKEY_FORMAT_ERROR);
    TestErrClear();
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_FREE(defaultEncode.data);
    BSL_SAL_FREE(seedOnlyEncode.data);
    BSL_SAL_FREE(providerEncode.data);
    BSL_SAL_FREE(providerPrivOnlyEncode.data);
    BSL_SAL_FREE(providerBothEncode.data);
    BSL_SAL_FREE(privOnlyEncode.data);
    BSL_SAL_FREE(bothEncode.data);
    BSL_SAL_FREE(privOnlyDefaultEncode.data);
    BSL_SAL_FREE(failedEncode.data);
    CRYPT_EAL_PkeyFreeCtx(key);
    CRYPT_EAL_PkeyFreeCtx(privOnlyKey);
    TestRandDeInit();
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_HITLS_SLHDSA_PQCCert_TC001(int format, int type, char *path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_PkeyCtx *key = NULL;
    BSL_Buffer encodeAsn1 = {0};
    uint8_t expectBuf[MAX_BUFF_SIZE * 2] = {};
    uint32_t expectBufLen = sizeof(expectBuf);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &key), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(key, NULL, format, type, &encodeAsn1), CRYPT_SUCCESS);

    ASSERT_EQ(ReadFile(path, expectBuf, encodeAsn1.dataLen, &expectBufLen), 0);
    ASSERT_COMPARE("key ", encodeAsn1.data, encodeAsn1.dataLen, expectBuf, expectBufLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_FREE(encodeAsn1.data);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

#if defined(HITLS_PKI_X509_VFY_IDENTITY)

static bool PkiSkipTest(int32_t algId, int32_t format)
{
#ifndef HITLS_BSL_PEM
    if (format == BSL_FORMAT_PEM) {
        return true;
    }
#else
    (void)format;
#endif
    switch (algId) {
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PKEY_RSA:
        case BSL_CID_RSASSAPSS:
            return false;
#endif
#ifdef HITLS_CRYPTO_ECDSA
        case CRYPT_PKEY_ECDSA:
            return false;
#endif
#ifdef HITLS_CRYPTO_SM2
        case CRYPT_PKEY_SM2:
            return false;
#endif
#ifdef HITLS_CRYPTO_ED25519
        case CRYPT_PKEY_ED25519:
            return false;
#endif
        default:
            return true;
    }
}
#endif // HITLS_PKI_X509_VFY_IDENTITY
/*
 * Test for exact hostname match, including case-insensitivity.
 */
/* BEGIN_CASE */
void SDV_PKI_HOSTNAME_EXACT_MATCH_TC001(int flag)
{
#if defined(HITLS_PKI_X509_VFY) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    uint32_t testFlag = flag == 0 ? 0 : HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD;
    TestMemInit();
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "", ""), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, " ", " "), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.openhitls.com", "www.openhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "WWW.OPENHITLS.COM", "www.openhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.openhitls.com", "WWW.OPENHITLS.COM"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "a.b.c.openhitls.com", "a.b.c.openhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.oPenHiTls.com", "www.oPenHiTls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.\nopenhitls.com", "www.\nopenhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "...", "..."), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "12...", "12..."), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, ".&..", ".&.."), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "12...@", "12...@"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "web-server-1.openhitls.com", "web-server-1.openhitls.com"),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "1.2.3.4.openhitls.com", "1.2.3.4.openhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.openhitls.COM", "www.openhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD, "www-*.openhitls.com",
        "www-1.openhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.web-server.openhitls.com", "app1.web-server.openhitls.com"),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "192.168.1.1", "192.168.1.1"), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
#else
    (void)flag;
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
 * Test for wildcard hostname match.
 */
/* BEGIN_CASE */
void SDV_PKI_HOSTNAME_WILDCARD_MATCH_TC002(int flag)
{
#if defined(HITLS_PKI_X509_VFY) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    uint32_t testFlag = flag == 0 ? 0 : HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD;
    TestMemInit();
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.openhitls.com", ".openhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.openhitls.com", "www.openhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.openhitls.com", "api.openhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.example.com.", "www.Example.com."), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.xn--bcher-kva.example", "www.xn--bcher-kva.example"),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD, "f*.com", "foo.com"),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD, "f*.openhitls.com",
        "foo.openhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD, "*o.openhitls.com",
        "foo.openhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD, "f*o.openhitls.com",
        "foo.openhitls.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD, "f*o.openhitls.com",
        "foo.openHITLS.com"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD, "f*o.openhitls.com",
        "fToo.openHITLS.com"), HITLS_PKI_SUCCESS);
    // RFC 6125
    ASSERT_EQ(HITLS_X509_MatchPattern(HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD, "baz*.example.net",
        "baz1.example.net"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD, "*baz.example.net",
        "foobaz.example.net"), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD, "b*z.example.net",
        "buzz.example.net"), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
#else
    (void)flag;
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
 * Test for hostname mismatch.
*/
/* BEGIN_CASE */
void SDV_PKI_HOSTNAME_MISMATCH_TC001(int flag)
{
#if defined(HITLS_PKI_X509_VFY) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    uint32_t testFlag = flag == 0 ? 0 : HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD;
    TestMemInit();
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.openhitls.com", ".openhitls.com."),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.openhitls.com", "www.google.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.openhitls.com", "mail.openhitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.openhitls.com", "www.openhitls.org"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "a.b.openhitls.com", "x.y.openhitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "openhitls.com", "www.openhitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.openhitls.com", "openhitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
EXIT:
    return;
#else
    (void)flag;
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
 * Test cases for invalid wildcard usage (e.g., multi-label, not leftmost).
 */
/* BEGIN_CASE */
void SDV_PKI_HOSTNAME_MISMATCH_TC002(int flag)
{
#if defined(HITLS_PKI_X509_VFY) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    uint32_t testFlag = flag == 0 ? 0 : HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD;
    TestMemInit();
    // Wildcard should not match multiple labels
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.com", "www.openhitls.com"), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.com.", "example.com."), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.com", "example.com"), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "XN--*.example.com", "xn--bcher-kva.example.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.openhitls.com", "openhitls.com"), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.openhitls.com", "api.v1.openhitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.*.com", "www.openhitls.com"), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    // Mismatch with wildcard
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.openhitls.com", "www.google.com"), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "f**o.openhitls.com", "fToo.openHITLS.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
EXIT:
    return;
#else
    (void)flag;
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
 * Test handling of invalid inputs like NULL, empty strings, and single dots.
 */
/* BEGIN_CASE */
void SDV_PKI_HOSTNAME_INVALID_INPUTS_TC001(int flag)
{
#if defined(HITLS_PKI_X509) && defined(HITLS_PKI_X509_CRT) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    uint32_t testFlag = flag == 0 ? 0 : HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD;
    TestMemInit();
    // More invalid inputs
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, NULL, "www.openhitls.com"), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.openhitls.com", NULL), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, NULL, NULL), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "a", ""), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "", "a"), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, ".", "a"), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, ".", "."), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*", "localhost"), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    // additional charactors
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.open\0hitls.com", "www.openhitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.openhitls.com", "www.open\0hitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.open\\hitls.com", "www.openhitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.openhitls.com", "www.open\\hitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.open\nhitls.com", "www.openhitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.openhitls.com", "www.open\nhitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "openhitls.com", "sub.openhitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "192.168.1.1", "192.168.1.2"), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "**..openhitls.com", "www.openhitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.openhitls.com", "www.openhhtls.com."),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "www.op\xE9nhitls.com", "www.openhitls.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
EXIT:
    return;
#else
    (void)flag;
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
 * Test that empty labels are compared rather than matching arbitrary hostname labels.
 */
/* BEGIN_CASE */
void SDV_PKI_HOSTNAME_EMPTY_LABEL_TC001(int flag)
{
#if defined(HITLS_PKI_X509_VFY) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    uint32_t testFlag = flag == 0 ? 0 : HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD;
    TestMemInit();
    // An empty label in the pattern must not match arbitrary hostname labels.
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, ".example.com", "www.example.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*..example.com", "www.dev.example.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "f*..example.com", "foo.dev.example.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_MatchPattern(testFlag, "*.dev..example.com", "www.dev..example.com"),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
#else
    (void)flag;
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
 * Test for HITLS_X509_VerifyHostname with various SANs.
 */
/* BEGIN_CASE */
void SDV_PKI_VERIFY_HOSTNAME_TC001(int algId, int format, Hex *encode, int flag)
{
#if defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    if (PkiSkipTest(algId, format)) {
        SKIP_TEST();
    }
    uint32_t testFlag = flag == 0 ? 0 : HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD;
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseBuff(format, (BSL_Buffer *)encode, &cert), HITLS_PKI_SUCCESS);
    ASSERT_NE(cert, NULL);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, -1, "test.hitls.com", strlen("test.hitls.com") - 1),
        HITLS_X509_ERR_INVALID_PARAM);
    TestErrClear();
    // Normal cases
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.hitls.com", strlen("test.hitls.com")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.hitls.net", strlen("test.hitls.net")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.openhitls.net", strlen("test.openhitls.net")),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.hello.com", strlen("test.hello.com")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.m.open.hitls.com", strlen("test.m.open.hitls.com")),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.hitls.com", strlen("test.hitls.com")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.xx.hitls.net", strlen("test.xx.hitls.net")),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.xy.hitls.net", strlen("test.xy.hitls.net")),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.xz.hitls.net", strlen("test.xz.hitls.net")),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "www.openhitls.com", strlen("www.openhitls.com")),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "www.openhitls.net", strlen("www.openhitls.net")),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "openhitls.com", strlen("openhitls.com")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "TEST.HITLS.COM", strlen("TEST.HITLS.COM")), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    // Abnormal cases
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "openhitls.com\0otherinfo", 23),
        HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, " ", strlen(" ")), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "hitls.com", strlen("hitls.com")),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "a.b.hitls.com", strlen("a.b.hitls.com")),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "www.hitls.org", strlen("www.hitls.org")),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.open.hitls.com", strlen("test.open.hitls.com")),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "m.open.hitls.com", strlen("m.open.hitls.com")),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "hitls.com", strlen("hitls.com")),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "a.b.hitls.com", strlen("a.b.hitls.com")),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "www.hitls.org", strlen("www.hitls.org")),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.open.hitls.com", strlen("test.open.hitls.com")),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "..", strlen("..")), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
EXIT:
    HITLS_X509_CertFree(cert);
#else
    UnusedParam2(algId, format, encode);
    (void)flag;
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
 * Test for HITLS_X509_VerifyHostname with CN, this cert has no Subject Alternative Name.
 */
/* BEGIN_CASE */
void SDV_PKI_VERIFY_HOSTNAME_WITH_CN_TC001(int algId, int format, Hex *encode, int flag)
{
#if defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    if (PkiSkipTest(algId, format)) {
        SKIP_TEST();
    }
    uint32_t testFlag = flag == 0 ? 0 : HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD;
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_ExtEntry *badSan = NULL;
    static uint8_t invalidSan[] = {BSL_ASN1_TAG_NULL, 0};
    ASSERT_EQ(HITLS_X509_CertParseBuff(format, (BSL_Buffer *)encode, &cert), HITLS_PKI_SUCCESS);
    ASSERT_NE(cert, NULL);

    ASSERT_EQ(HITLS_X509_VerifyHostname(NULL, testFlag, NULL, strlen("")), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyHostname(NULL, testFlag, "", strlen("")), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyHostname(NULL, testFlag, "\0", strlen("\0")), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.hitls.com", strlen("test.hitls.com")),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, testFlag, "test.openhitls.com", strlen("test.openhitls.com")),
        HITLS_PKI_SUCCESS);

    badSan = BSL_SAL_Calloc(1, sizeof(HITLS_X509_ExtEntry));
    ASSERT_NE(badSan, NULL);
    badSan->cid = BSL_CID_CE_SUBJECTALTNAME;
    badSan->extnValue.buff = invalidSan;
    badSan->extnValue.len = sizeof(invalidSan);
    ASSERT_EQ(BSL_LIST_AddElement(cert->tbs.ext.extList, badSan, BSL_LIST_POS_END), BSL_SUCCESS);
    badSan = NULL;
    ASSERT_NE(HITLS_X509_VerifyHostname(cert, testFlag, "test.openhitls.com", strlen("test.openhitls.com")),
        HITLS_PKI_SUCCESS);
    TestErrClear();

EXIT:
    BSL_SAL_Free(badSan);
    HITLS_X509_CertFree(cert);
#else
    UnusedParam2(algId, format, encode);
    (void)flag;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test SDV_PKI_VERIFY_CN_ENCODING_TC001
 * @brief Check CN string conversion and hostname rejection for non-ASCII or invalid encodings.
 * @precon Certificate parsing and identity verification are enabled.
 * @expect CN extraction returns decoded UTF-8 or a conversion error; hostname verification fails.
 */
/* BEGIN_CASE */
void SDV_PKI_VERIFY_CN_ENCODING_TC001(int tag, Hex *value, Hex *expectedUtf8, char *hostname, int expectedRet)
{
#if defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    HITLS_X509_Cert *cert = NULL;
    BSL_Buffer cn = {0};
    uint8_t cnOid[] = {0x55, 0x04, 0x03};
    HITLS_X509_NameNode node = {
        .nameType = {BSL_ASN1_TAG_OBJECT_ID, sizeof(cnOid), cnOid},
        .nameValue = {(uint8_t)tag, value->len, value->x},
        .layer = 2
    };
    uint32_t flags[] = {0, HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD};
    TestMemInit();
    cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);
    ASSERT_EQ(BSL_LIST_AddElement(cert->tbs.subjectName, &node, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_SUBJECT_CN_STR, &cn, sizeof(cn)), expectedRet);
    if (expectedRet == HITLS_PKI_SUCCESS) {
        ASSERT_NE(cn.data, NULL);
        ASSERT_COMPARE("decoded CN", cn.data, cn.dataLen, expectedUtf8->x, expectedUtf8->len);
        ASSERT_EQ(cn.data[cn.dataLen], 0);
        ASSERT_TRUE(TestIsErrStackEmpty());
    } else {
        ASSERT_EQ(cn.data, NULL);
        ASSERT_EQ(cn.dataLen, 0);
        TestErrClear();
    }
    for (uint32_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
        int32_t ret = HITLS_X509_VerifyHostname(cert, flags[i], hostname, strlen(hostname));
        ASSERT_EQ(ret, expectedRet == HITLS_PKI_SUCCESS ? HITLS_X509_ERR_VFY_HOSTNAME_FAIL : expectedRet);
        TestErrClear();
    }
EXIT:
    BSL_SAL_FREE(cn.data);
    if (cert != NULL) {
        BSL_LIST_DeleteAll(cert->tbs.subjectName, FreeListData);
    }
    HITLS_X509_CertFree(cert);
#else
    (void)tag;
    (void)value;
    (void)expectedUtf8;
    (void)hostname;
    (void)expectedRet;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test SDV_PKI_VERIFY_HOSTNAME_SAN_ZERO_LEN_TC001
 * @title Hostname verification with zero-length SAN DNS entry
 */
/* BEGIN_CASE */
void SDV_PKI_VERIFY_HOSTNAME_SAN_ZERO_LEN_TC001(char *certPath)
{
#if defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_ExtSan san = {0};
    bool hasZeroLenDns = false;

    // Certificate parses successfully (zero-length entry not rejected).
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, certPath, &cert), HITLS_PKI_SUCCESS);
    ASSERT_NE(cert, NULL);

    // SAN list contains 4 entries including a zero-length DNS entry.
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_SAN, &san, sizeof(HITLS_X509_ExtSan)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(san.names), 4); // 
    for (BslListNode *node = BSL_LIST_FirstNode(san.names); node != NULL;
        node = BSL_LIST_GetNextNode(san.names, node)) {
        HITLS_X509_GeneralName *gn = (HITLS_X509_GeneralName *)BSL_LIST_GetData(node);
        if (gn != NULL && gn->type == HITLS_X509_GN_DNS && gn->value.dataLen == 0) {
            hasZeroLenDns = true;
        }
    }
    ASSERT_TRUE(hasZeroLenDns);

    // "test.example.com" matches via "*.example.com".
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, 0, "test.example.com", strlen("test.example.com")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD,
        "test.example.com", strlen("test.example.com")), HITLS_PKI_SUCCESS);

    // "example.com" does NOT match (CN fallback not triggered because SAN has DNS).
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, 0, "example.com", strlen("example.com")),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    TestErrClear();
    ASSERT_EQ(HITLS_X509_VerifyHostname(cert, HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD,
        "example.com", strlen("example.com")), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    TestErrClear();

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_ClearSubjectAltName(&san);
    HITLS_X509_CertFree(cert);
#else
    (void)certPath;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test SDV_X509_PARSE_NAME_LIST_UTF8_CACHE_TC001
 * @title Parsed name UTF-8 canonical cache test
 * @brief
 *    1. Construct two ASN.1 encoded name lists whose original string encodings differ
 *       but whose canonical UTF-8 values are expected to be equivalent.
 *    2. Parse both name lists with `HITLS_X509_ParseNameList`.
 *    3. Obtain the layer-2 name nodes and verify that their `utf8Value` cache has been
 *       initialized as `BSL_ASN1_TAG_UTF8STRING`.
 *    4. Verify that the cached canonical UTF-8 content of both parsed nodes matches the
 *       expected normalized UTF-8 value.
 *    5. Compare the two parsed name lists and verify that the canonical UTF-8 cache makes
 *       the names compare equal.
 * @expect
 *    1. Both name lists are parsed successfully.
 *    2. The parsed layer-2 nodes contain initialized UTF-8 canonical cache values.
 *    3. The cached UTF-8 values match the expected normalized result.
 *    4. `HITLS_X509_CmpNameNode` returns `HITLS_PKI_SUCCESS`.
 */
/* BEGIN_CASE */
void SDV_X509_PARSE_NAME_LIST_UTF8_CACHE_TC001(Hex *nameAHex, Hex *nameBHex, Hex *expectUtf8)
{
    BSL_ASN1_Buffer nameA = {0};
    BSL_ASN1_Buffer nameB = {0};
    BslList *listA = NULL;
    BslList *listB = NULL;
    HITLS_X509_NameNode *nodeA = NULL;
    HITLS_X509_NameNode *nodeB = NULL;

    TestMemInit();
    nameA.buff = nameAHex->x;
    nameA.len = nameAHex->len;
    nameB.buff = nameBHex->x;
    nameB.len = nameBHex->len;
    listA = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    listB = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    ASSERT_TRUE(listA != NULL);
    ASSERT_TRUE(listB != NULL);
    ASSERT_EQ(HITLS_X509_ParseNameList(&nameA, listA), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_ParseNameList(&nameB, listB), HITLS_PKI_SUCCESS);

    nodeA = GetLayer2NameNode(listA);
    nodeB = GetLayer2NameNode(listB);
    ASSERT_TRUE(nodeA != NULL);
    ASSERT_TRUE(nodeB != NULL);
    ASSERT_EQ(nodeA->utf8Value.tag, BSL_ASN1_TAG_UTF8STRING);
    ASSERT_EQ(nodeB->utf8Value.tag, BSL_ASN1_TAG_UTF8STRING);
    ASSERT_COMPARE("parsed utf8 cache a", nodeA->utf8Value.buff, nodeA->utf8Value.len, expectUtf8->x, expectUtf8->len);
    ASSERT_COMPARE("parsed utf8 cache b", nodeB->utf8Value.buff, nodeB->utf8Value.len, expectUtf8->x, expectUtf8->len);
    ASSERT_EQ(HITLS_X509_CmpNameNode(listA, listB), HITLS_PKI_SUCCESS);
EXIT:
    BSL_LIST_FREE(listA, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeParsedNameNode);
    BSL_LIST_FREE(listB, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeParsedNameNode);
}
/* END_CASE */

/**
 * @test SDV_X509_CMP_EMPTY_NAME_NODE_TC001
 * @title Compare empty name nodes
 * @brief Compare equal zero-length name fields without calling memcmp.
 * @expect Comparison succeeds and memcmp is not called.
 */
/* BEGIN_CASE */
void SDV_X509_CMP_EMPTY_NAME_NODE_TC001(void)
{
    HITLS_X509_NameNode nodeA = {
        .nameType.tag = BSL_ASN1_TAG_OBJECT_ID,
        .nameValue.tag = BSL_ASN1_TAG_UTF8STRING,
        .layer = 2,
    };
    HITLS_X509_NameNode nodeB = nodeA;
    BslList *listA = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    BslList *listB = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    ASSERT_TRUE(listA != NULL);
    ASSERT_TRUE(listB != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(listA, &nodeA, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(listB, &nodeB, BSL_LIST_POS_END), BSL_SUCCESS);

    g_zeroLenMemcmpCalls = 0;
    STUB_REPLACE(memcmp, StubMemcmp);
    int32_t ret = HITLS_X509_CmpNameNode(listA, listB);
    STUB_RESTORE(memcmp);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(g_zeroLenMemcmpCalls, 0);

EXIT:
    STUB_RESTORE(memcmp);
    BSL_LIST_FreeWithoutData(listA);
    BSL_LIST_FreeWithoutData(listB);
}
/* END_CASE */

/**
 * @test SDV_X509_PARSE_NAME_LIST_UTF8_CACHE_MULTI_THREAD_TC001
 * @title Concurrent parsed name UTF-8 cache compare test
 * @brief
 *    1. Construct two ASN.1 encoded name lists whose canonical UTF-8 values are expected
 *       to be equivalent after parsing.
 *    2. Parse both name lists with `HITLS_X509_ParseNameList` so that layer-2 nodes carry
 *       cached canonical UTF-8 values.
 *    3. Set non-default current nodes for both parsed name lists.
 *    4. Create four threads and concurrently call `HITLS_X509_CmpNameNode` on the same
 *       pair of parsed name lists.
 *    5. Repeat the comparison 200 times in each thread and verify that every comparison
 *       succeeds and does not change either list current pointer.
 *    6. Wait for all threads to finish and verify that all thread results are successful
 *       and the error stack remains empty.
 * @expect
 *    1. Both name lists are parsed successfully.
 *    2. Concurrent name comparisons based on cached canonical UTF-8 succeed.
 *    3. All threads return `HITLS_PKI_SUCCESS`.
 *    4. The `curr` pointer of both name lists remains unchanged after concurrent comparison.
 *    5. No unexpected error is left in the stack.
 */
/* BEGIN_CASE */
void SDV_X509_PARSE_NAME_LIST_UTF8_CACHE_MULTI_THREAD_TC001(Hex *nameAHex, Hex *nameBHex)
{
    BSL_ASN1_Buffer nameA = {0};
    BSL_ASN1_Buffer nameB = {0};
    BslList *listA = NULL;
    BslList *listB = NULL;
    pthread_t thrd[4] = {0};
    X509CmpNameThreadArg arg[4];
    BslListNode *expectCurrA = NULL;
    BslListNode *expectCurrB = NULL;

    TestMemInit();
    BSL_GLOBAL_Init();
    nameA.buff = nameAHex->x;
    nameA.len = nameAHex->len;
    nameB.buff = nameBHex->x;
    nameB.len = nameBHex->len;
    listA = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    listB = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    ASSERT_TRUE(listA != NULL);
    ASSERT_TRUE(listB != NULL);
    ASSERT_EQ(HITLS_X509_ParseNameList(&nameA, listA), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_ParseNameList(&nameB, listB), HITLS_PKI_SUCCESS);

    expectCurrA = BSL_LIST_GetNextNode(listA, BSL_LIST_FirstNode(listA));
    expectCurrB = BSL_LIST_GetNextNode(listB, BSL_LIST_FirstNode(listB));
    ASSERT_NE(expectCurrA, NULL);
    ASSERT_NE(expectCurrB, NULL);
    listA->curr = expectCurrA;
    listB->curr = expectCurrB;

    X509CmpNameThreadArg initArg[4] = {
        {listA, listB, expectCurrA, expectCurrB, BSL_INTERNAL_EXCEPTION},
        {listA, listB, expectCurrA, expectCurrB, BSL_INTERNAL_EXCEPTION},
        {listA, listB, expectCurrA, expectCurrB, BSL_INTERNAL_EXCEPTION},
        {listA, listB, expectCurrA, expectCurrB, BSL_INTERNAL_EXCEPTION}
    };
    (void)memcpy(arg, initArg, sizeof(initArg));
    for (uint32_t i = 0; i < sizeof(thrd) / sizeof(thrd[0]); i++) {
        ASSERT_TRUE(pthread_create(&thrd[i], NULL, (void *)X509CmpNameThread, &arg[i]) == 0);
    }
    for (uint32_t i = 0; i < sizeof(thrd) / sizeof(thrd[0]); i++) {
        pthread_join(thrd[i], NULL);
        ASSERT_EQ(arg[i].result, HITLS_PKI_SUCCESS);
    }
    ASSERT_TRUE(listA->curr == expectCurrA);
    ASSERT_TRUE(listB->curr == expectCurrB);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_LIST_FREE(listA, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeParsedNameNode);
    BSL_LIST_FREE(listB, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeParsedNameNode);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CRL_PARSE_NAME_LIST_TC001(Hex *buff)
{
    TestMemInit();
    BSL_ASN1_Buffer name = {0};
    name.buff = buff->x;
    name.len = buff->len;
    BSL_ASN1_List *list = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    ASSERT_TRUE(list != NULL);
    ASSERT_EQ(HITLS_X509_ParseNameList(&name, list), BSL_ASN1_ERR_DECODE_LEN);
EXIT:
    BSL_LIST_FreeWithoutData(list);
}
/* END_CASE */

/**
 * @test SDV_X509_PARSE_NAME_LIST_UTF8_CACHE_TC002
 * @title Parsed name UTF-8 cache cleanup on parse failure test
 * @brief
 *    1. Construct an invalid ASN.1 encoded name list whose string field cannot be converted
 *       into a valid canonical UTF-8 cache value.
 *    2. Call `HITLS_X509_ParseNameList` and verify that it returns the expected parse error.
 *    3. Verify that the target name list does not retain any partially parsed nodes after
 *       the failure.
 * @expect
 *    1. `HITLS_X509_ParseNameList` returns the expected error code.
 *    2. The parsed name list is rolled back to empty and no residual node remains.
 */
/* BEGIN_CASE */
void SDV_X509_PARSE_NAME_LIST_UTF8_CACHE_TC002(Hex *buff, int expectRet)
{
#if defined(HITLS_PKI_X509_CRT_PARSE) || defined(HITLS_PKI_X509_CRL_PARSE) || defined(HITLS_PKI_X509_CSR_PARSE)
    TestMemInit();
    BSL_ASN1_Buffer name = {0};
    BslList *list = NULL;

    name.buff = buff->x;
    name.len = buff->len;
    list = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    ASSERT_TRUE(list != NULL);
    ASSERT_EQ(HITLS_X509_ParseNameList(&name, list), expectRet);
    ASSERT_EQ(BSL_LIST_COUNT(list), 0);
EXIT:
    BSL_LIST_FREE(list, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeParsedNameNode);
#else
    (void)buff;
    (void)expectRet;
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_PKI_VERIFY_IP_TC001()
{
#if defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    char *path = "../testdata/tls/certificate/der/rsa_with_san_ext/server.der";
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyIp(NULL, "192.168.0.1", strlen("192.168.0.1")), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyIp(NULL, NULL, strlen("192.168.0.1")), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyIp(NULL, "192.168.0.1", 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyIp(cert, "192.168.0.1", strlen("192.168.0.1") + 1), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyIp(cert, "192.168.0.1", strlen("192.168.0.1")), HITLS_X509_ERR_VFY_IP_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyIp(cert, "::ffff:192.0.2.\0128", strlen("::ffff:192.0.2.128")), HITLS_X509_ERR_INVALID_PARAM);
    TestErrClear();
    // Normal cases
    ASSERT_EQ(HITLS_X509_VerifyIp(cert, "::ffff:192.0.2.128", strlen("::ffff:192.0.2.128")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyIp(cert, "0000:0000:0000:0000:0000:ffff:192.0.2.128",
        strlen("0000:0000:0000:0000:0000:ffff:192.0.2.128")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyIp(cert, "0000:0000:0000:0000:0000:ffff:c000:0280",
        strlen("0000:0000:0000:0000:0000:ffff:c000:0280")), HITLS_PKI_SUCCESS);
EXIT:
    HITLS_X509_CertFree(cert);
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_PKI_VERIFY_IDENTITY_TC001()
{
#if defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    char *path = "../testdata/tls/certificate/der/rsa_with_san_ext/server.der";
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyIdentity(NULL, 0, HITLS_GEN_IP, "192.168.0.1", strlen("192.168.0.1")),
        HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyIdentity(NULL, 0, HITLS_GEN_IP, NULL, strlen("192.168.0.1")),
        HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyIdentity(NULL, 0, HITLS_GEN_IP, "192.168.0.1", 0), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyIdentity(cert, 0, HITLS_GEN_IP, "192.168.0.1", strlen("192.168.0.1") + 1),
        HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyIdentity(cert, 0, HITLS_GEN_IP, "192.168.0.1", strlen("192.168.0.1")),
        HITLS_X509_ERR_VFY_IP_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyIdentity(cert, 0, HITLS_GEN_IP, "::ffff:192.0.2.\0128", strlen("::ffff:192.0.2.128")),
        HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_VerifyIdentity(cert, 0, HITLS_GEN_IP, "00000000000000000000FFFFC0000280",
        strlen("00000000000000000000FFFFC0000280")), HITLS_X509_ERR_INVALID_PARAM);
    TestErrClear();
    // Normal cases
    ASSERT_EQ(HITLS_X509_VerifyIdentity(cert, 0, HITLS_GEN_IP, "::ffff:192.0.2.128", strlen("::ffff:192.0.2.128")),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyIdentity(cert, 0, HITLS_GEN_IP, "0000:0000:0000:0000:0000:ffff:192.0.2.128",
        strlen("0000:0000:0000:0000:0000:ffff:192.0.2.128")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyIdentity(cert, 0, HITLS_GEN_IP, "0000:0000:0000:0000:0000:ffff:c000:0280",
        strlen("0000:0000:0000:0000:0000:ffff:c000:0280")), HITLS_PKI_SUCCESS);
    
    ASSERT_EQ(HITLS_X509_VerifyIdentity(cert, HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD, HITLS_GEN_DNS,
        "abc.wildcard.com", strlen("abc.wildcard.com")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyIdentity(cert, 0, HITLS_GEN_DNS, "abc.www.wildcard.com", strlen("abc.www.wildcard.com")),
        HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyIdentity(cert, HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD, HITLS_GEN_DNS,
        "www.example.com", strlen("www.example.com")), HITLS_PKI_SUCCESS);
EXIT:
    HITLS_X509_CertFree(cert);
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_PKI_VERIFY_URI_AUTHORITY_TC001(char *presented, char *reference, int expected)
{
#if defined(HITLS_PKI_X509_CRT_GEN) && defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    TestMemInit();
    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    BslList *names = BSL_LIST_New(sizeof(HITLS_X509_GeneralName));
    ASSERT_NE(cert, NULL);
    ASSERT_NE(names, NULL);
    HITLS_X509_GeneralName uriName = {
        HITLS_X509_GN_URI, {(uint8_t *)presented, (uint32_t)strlen(presented)}
    };
    HITLS_X509_ExtSan san = {false, names};
    ASSERT_EQ(BSL_LIST_AddElement(names, &uriName, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SAN, &san, sizeof(san)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyUriId(cert, 0, reference, strlen(reference)), expected);
    TestErrClear();
EXIT:
    HITLS_X509_CertFree(cert);
    BSL_LIST_FREE(names, FreeSanListData);
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_PKI_VERIFY_URI_SRV_ID_TC001()
{
#if defined(HITLS_PKI_X509_CRT_GEN) && defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY_IDENTITY)
    TestMemInit();
    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    HITLS_X509_Cert *certNoId = NULL;
    BslList *names = BSL_LIST_New(sizeof(HITLS_X509_GeneralName));
    ASSERT_NE(cert, NULL);
    ASSERT_NE(names, NULL);

    char *uri = "sip://voice.example.edu";
    char *uriWithAuthority = "https://user@example.com:443/path?query#frag";
    char *uriWithWildcard = "sip://*.wild.example.com";
    char *uriWithPartialWildcard = "sip://f*.partial.example.com";
    char *srv = "_imaps.example.net";
    HITLS_X509_GeneralName uriName = {HITLS_X509_GN_URI, {(uint8_t *)uri, (uint32_t)strlen(uri)}};
    HITLS_X509_GeneralName uriAuthorityName = {
        HITLS_X509_GN_URI, {(uint8_t *)uriWithAuthority, (uint32_t)strlen(uriWithAuthority)}
    };
    HITLS_X509_GeneralName uriWildcardName = {
        HITLS_X509_GN_URI, {(uint8_t *)uriWithWildcard, (uint32_t)strlen(uriWithWildcard)}
    };
    HITLS_X509_GeneralName uriPartialWildcardName = {
        HITLS_X509_GN_URI, {(uint8_t *)uriWithPartialWildcard, (uint32_t)strlen(uriWithPartialWildcard)}
    };
    HITLS_X509_GeneralName srvName = {HITLS_X509_GN_SRV, {(uint8_t *)srv, (uint32_t)strlen(srv)}};
    HITLS_X509_ExtSan san = {false, names};

    ASSERT_EQ(BSL_LIST_AddElement(names, &uriName, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(names, &uriAuthorityName, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(names, &uriWildcardName, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(names, &uriPartialWildcardName, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(names, &srvName, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_SAN, &san, sizeof(HITLS_X509_ExtSan)), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_VerifyUriId(cert, 0, "SIP://voice.example.edu", strlen("SIP://voice.example.edu")),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyUriId(cert, 0, "sip://voice.example.edu/path;transport=tcp",
        strlen("sip://voice.example.edu/path;transport=tcp")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyUriId(cert, 0, "SIPS://voice.example.edu", strlen("SIPS://voice.example.edu")),
        HITLS_X509_ERR_VFY_URI_ID_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyUriId(cert, 0, "https://example.com", strlen("https://example.com")),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyUriId(cert, 0, "sip://voice.wild.example.com",
        strlen("sip://voice.wild.example.com")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyUriId(cert, 0, "sip://a.b.wild.example.com",
        strlen("sip://a.b.wild.example.com")), HITLS_X509_ERR_VFY_URI_ID_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyUriId(cert, 0, "sip://foo.partial.example.com",
        strlen("sip://foo.partial.example.com")), HITLS_X509_ERR_VFY_URI_ID_FAIL);
    ASSERT_EQ(HITLS_X509_VerifyUriId(cert, HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD,
        "sip://foo.partial.example.com", strlen("sip://foo.partial.example.com")), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifyUriId(cert, 0, "sip://other.example.edu", strlen("sip://other.example.edu")),
        HITLS_X509_ERR_VFY_URI_ID_FAIL);
    TestErrClear();
    ASSERT_EQ(HITLS_X509_VerifySrvId(cert, 0, "_IMAPS.example.net", strlen("_IMAPS.example.net")),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_VerifySrvId(cert, 0, "imaps.example.net", strlen("imaps.example.net")),
        HITLS_X509_ERR_INVALID_PARAM);
    TestErrClear();
    ASSERT_EQ(HITLS_X509_VerifySrvId(cert, 0, "_imap.example.net", strlen("_imap.example.net")),
        HITLS_X509_ERR_VFY_SRV_ID_FAIL);

    certNoId = HITLS_X509_CertNew();
    ASSERT_NE(certNoId, NULL);
    ASSERT_EQ(HITLS_X509_VerifyUriId(certNoId, 0, "sip://voice.example.edu", strlen("sip://voice.example.edu")),
        HITLS_X509_ERR_VFY_URI_ID_FAIL);
    ASSERT_EQ(HITLS_X509_VerifySrvId(certNoId, 0, "_imaps.example.net", strlen("_imaps.example.net")),
        HITLS_X509_ERR_VFY_SRV_ID_FAIL);
    HITLS_X509_CertFree(certNoId);
    certNoId = NULL;
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(certNoId);
    HITLS_X509_CertFree(cert);
    BSL_LIST_FREE(names, FreeSanListData);
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_GetAia_TC001(Hex *encode, int ret, int descCount, int ocspUriPresent, Hex *ocspUri)
{
    TestMemInit();

    BSL_ASN1_Buffer asnExt = {BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED, encode->len, encode->x};
    HITLS_X509_ExtAia aia = {0};

    HITLS_X509_Ext *ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_NE(ext, NULL);
    ASSERT_EQ(HITLS_X509_ParseExt(&asnExt, ext), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_GET_AIA, &aia, sizeof(HITLS_X509_ExtAia)), ret);
    if (ret == HITLS_PKI_SUCCESS) {
        ASSERT_EQ(BSL_LIST_COUNT(aia.descriptions), descCount);
        bool foundOcsp = false;
        for (BslListNode *node = BSL_LIST_FirstNode(aia.descriptions); node != NULL;
            node = BSL_LIST_GetNextNode(aia.descriptions, node)) {
            HITLS_X509_AccessDescription *ad = (HITLS_X509_AccessDescription *)BSL_LIST_GetData(node);
            BslCid cid = BSL_OBJ_GetCidFromOidBuff(ad->oid.data, ad->oid.dataLen);
            if (cid == BSL_CID_AD_OCSP && ad->location.type == HITLS_X509_GN_URI) {
                foundOcsp = true;
                ASSERT_COMPARE("OCSP URI", (uint8_t *)ad->location.value.data, ad->location.value.dataLen,
                    ocspUri->x, ocspUri->len);
            }
        }
        ASSERT_EQ(foundOcsp, ocspUriPresent);
        ASSERT_TRUE(TestIsErrStackEmpty());
    }

EXIT:
    HITLS_X509_ClearAia(&aia);
    HITLS_X509_ExtFree(ext);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_GetTlsFeature_TC001(Hex *encode, int ret, int featCount, int hasStatusRequest)
{
    TestMemInit();

    BSL_ASN1_Buffer asnExt = {BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED, encode->len, encode->x};
    HITLS_X509_ExtTlsFeature tlsFeat = {0};

    HITLS_X509_Ext *ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_NE(ext, NULL);
    ASSERT_EQ(HITLS_X509_ParseExt(&asnExt, ext), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_GET_TLSFEATURE, &tlsFeat, sizeof(HITLS_X509_ExtTlsFeature)), ret);
    if (ret == HITLS_PKI_SUCCESS) {
        ASSERT_EQ(BSL_LIST_COUNT(tlsFeat.features), featCount);
        bool found = false;
        for (BslListNode *node = BSL_LIST_FirstNode(tlsFeat.features); node != NULL;
            node = BSL_LIST_GetNextNode(tlsFeat.features, node)) {
            int32_t *feat = (int32_t *)BSL_LIST_GetData(node);
            if (*feat == HITLS_X509_TLSFEATURE_STATUS_REQUEST) {
                found = true;
            }
        }
        ASSERT_EQ(found, hasStatusRequest);
        ASSERT_TRUE(TestIsErrStackEmpty());
    }

EXIT:
    HITLS_X509_ClearTlsFeature(&tlsFeat);
    HITLS_X509_ExtFree(ext);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_CheckOcspNoCheck_TC001(Hex *encode, int ret, int isPresent)
{
    TestMemInit();

    BSL_ASN1_Buffer asnExt = {BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED, encode->len, encode->x};
    bool isExist = false;

    HITLS_X509_Ext *ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_NE(ext, NULL);
    ASSERT_EQ(HITLS_X509_ParseExt(&asnExt, ext), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_CHECK_OCSP_NOCHECK, &isExist, sizeof(bool)), ret);
    ASSERT_EQ(isExist, isPresent);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_ExtFree(ext);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_CheckSki_Regression_TC001(Hex *encode, int ret, int isPresent)
{
    TestMemInit();

    BSL_ASN1_Buffer asnExt = {BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED, encode->len, encode->x};
    bool isExist = false;

    HITLS_X509_Ext *ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_NE(ext, NULL);
    ASSERT_EQ(HITLS_X509_ParseExt(&asnExt, ext), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_CHECK_SKI, &isExist, sizeof(bool)), ret);
    ASSERT_EQ(isExist, isPresent);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_ExtFree(ext);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_GetAia_NoExt_TC001(Hex *encode)
{
    TestMemInit();

    BSL_ASN1_Buffer asnExt = {BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED, encode->len, encode->x};
    HITLS_X509_ExtAia aia = {0};

    HITLS_X509_Ext *ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_NE(ext, NULL);
    ASSERT_EQ(HITLS_X509_ParseExt(&asnExt, ext), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_GET_AIA, &aia, sizeof(HITLS_X509_ExtAia)),
        HITLS_X509_ERR_EXT_NOT_FOUND);

EXIT:
    HITLS_X509_ExtFree(ext);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_EXT_GetTlsFeature_NoExt_TC001(Hex *encode)
{
    TestMemInit();

    BSL_ASN1_Buffer asnExt = {BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED, encode->len, encode->x};
    HITLS_X509_ExtTlsFeature tlsFeat = {0};

    HITLS_X509_Ext *ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    ASSERT_NE(ext, NULL);
    ASSERT_EQ(HITLS_X509_ParseExt(&asnExt, ext), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_GET_TLSFEATURE, &tlsFeat, sizeof(HITLS_X509_ExtTlsFeature)),
        HITLS_X509_ERR_EXT_NOT_FOUND);

EXIT:
    HITLS_X509_ExtFree(ext);
}
/* END_CASE */
