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
#include "hitls_build.h"
#include "bsl_err.h"
#include "bsl_errno.h"
#include "bsl_sal.h"
#include "sal_file.h"
#include "bsl_list.h"
#include "crypt_eal_md.h"
#include "crypt_eal_rand.h"
#include "crypt_errno.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_ocsp.h"
#include "hitls_ocsp_local.h"
#include "hitls_x509_local.h"
#include "hitls_pki_errno.h"
#include "stub_utils.h"
#include "test.h"
#include "crypto_test_util.h"

#define CERT_CA "../testdata/cert/ocsp/c01-h0-rootca.cert.pem"
#define CERT_A "../testdata/cert/ocsp/c01-h1-leaf-by-h0.cert.pem"
#define CERT_B "../testdata/cert/ocsp/c01b-h1-leaf-by-h0.cert.pem"

STUB_DEFINE_RET2(int32_t, CRYPT_EAL_Randbytes, uint8_t *, uint32_t);

static uint32_t g_randLen;

static int32_t FixedRandom(uint8_t *out, uint32_t len)
{
    uint32_t i;
    g_randLen = len;
    for (i = 0; i < len; i++) {
        out[i] = (uint8_t)i;
    }
    return CRYPT_SUCCESS;
}

static int32_t FailedRandom(uint8_t *out, uint32_t len)
{
    (void)out;
    (void)len;
    return CRYPT_MEM_ALLOC_FAIL;
}
#include "crypt_eal_pkey.h"
#include "crypt_eal_codecs.h"
#include "crypt_params_key.h"
#include "bsl_params.h"
#include "bsl_obj.h"
#include "hitls_pki_x509.h"
#include "hitls_pki_utils.h"

static bool CheckSignedDer(BSL_Buffer der, Hex *expectedAlg, HITLS_X509_Cert *cert, int flags)
{
    BSL_Buffer outer = {0}, tbs = {0}, name = {0}, dn = {0}, expectedDn = {0};
    BSL_Buffer wrapper = {0}, signature = {0}, alg = {0}, value = {0}, certs = {0}, certDer = {0};
    uint8_t tag = 0;
    uint8_t *algStart;
    uint32_t algLen;
    bool success = false;

    ASSERT_TRUE(ReadTlv(&der, &tag, &outer));
    ASSERT_EQ(tag, 0x30); /* 0x30: constructed ASN.1 SEQUENCE. */
    ASSERT_EQ(der.dataLen, 0);
    ASSERT_TRUE(ReadTlv(&outer, &tag, &tbs));
    ASSERT_EQ(tag, 0x30); /* 0x30: constructed ASN.1 SEQUENCE. */
    ASSERT_TRUE(ReadTlv(&tbs, &tag, &name));
    ASSERT_EQ(tag, 0xa1); /* 0xa1: constructed context-specific tag [1]. */
    ASSERT_TRUE(ReadTlv(&name, &tag, &dn));
    ASSERT_EQ(tag, 0xa4); /* 0xa4: directoryName, constructed context-specific tag [4]. */
    ASSERT_EQ(name.dataLen, 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ENCODE_SUBJECT_DN, &expectedDn, sizeof(BSL_Buffer *)), 0);
    ASSERT_COMPARE("requestorName", dn.data, dn.dataLen, expectedDn.data, expectedDn.dataLen);

    ASSERT_TRUE(ReadTlv(&outer, &tag, &wrapper));
    ASSERT_EQ(tag, 0xa0); /* 0xa0: constructed context-specific tag [0]. */
    ASSERT_EQ(outer.dataLen, 0);
    ASSERT_TRUE(ReadTlv(&wrapper, &tag, &signature));
    ASSERT_EQ(tag, 0x30); /* 0x30: constructed ASN.1 SEQUENCE. */
    ASSERT_EQ(wrapper.dataLen, 0);
    algStart = signature.data;
    algLen = signature.dataLen;
    ASSERT_TRUE(ReadTlv(&signature, &tag, &alg));
    ASSERT_EQ(tag, 0x30); /* 0x30: constructed ASN.1 SEQUENCE. */
    algLen -= signature.dataLen;
    ASSERT_COMPARE("signatureAlgorithm", algStart, algLen, expectedAlg->x, expectedAlg->len);
    ASSERT_TRUE(ReadTlv(&signature, &tag, &value));
    ASSERT_EQ(tag, 3); /* 3 (0x03): ASN.1 BIT STRING. */
    ASSERT_TRUE(value.dataLen > 1 && value.data[0] == 0);
    if (flags & HITLS_OCSP_SIGN_NOCERTS) {
        ASSERT_EQ(signature.dataLen, 0);
    } else {
        ASSERT_TRUE(ReadTlv(&signature, &tag, &wrapper));
        ASSERT_EQ(tag, 0xa0); /* 0xa0: constructed context-specific tag [0]. */
        ASSERT_EQ(signature.dataLen, 0);
        ASSERT_TRUE(ReadTlv(&wrapper, &tag, &certs));
        ASSERT_EQ(tag, 0x30); /* 0x30: constructed ASN.1 SEQUENCE. */
        ASSERT_EQ(wrapper.dataLen, 0);
        ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &certDer), 0);
        ASSERT_COMPARE("embedded certificate", certs.data, certs.dataLen, certDer.data, certDer.dataLen);
    }
    success = true;
EXIT:
    BSL_SAL_Free(expectedDn.data);
    BSL_SAL_Free(certDer.data);
    return success;
}
#include "bsl_asn1.h"

STUB_DEFINE_RET5(int32_t, BSL_ASN1_EncodeTemplate, BSL_ASN1_Template *, BSL_ASN1_Buffer *, uint32_t,
    uint8_t **, uint32_t *);

static int32_t FailTbs(BSL_ASN1_Template *templ, BSL_ASN1_Buffer *asns, uint32_t count,
    uint8_t **out, uint32_t *len)
{
    int32_t ret;
    /* 3 fields: request [1] name, SEQUENCE list (0x30), and [2] extensions. */
    if (count == 3 && asns[0].tag == 0xa1 && asns[1].tag == 0x30 && asns[2].tag == 0xa2) {
        g_injected = true;
        return BSL_MALLOC_FAIL;
    }
    STUB_RESTORE(BSL_ASN1_EncodeTemplate);
    ret = BSL_ASN1_EncodeTemplate(templ, asns, count, out, len);
    STUB_REPLACE(BSL_ASN1_EncodeTemplate, FailTbs);
    return ret;
}

/* END_HEADER */

/**
 * @test SDV_PKI_OCSP_SINGLE_REQ_CREATE_TC001
 * @brief Reject a NULL CertID.
 * @expect NULL and the exact error code.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SINGLE_REQ_CREATE_TC001(void)
{
    HITLS_OCSP_SingleReq *single = NULL;

    TestMemInit();

    single = HITLS_OCSP_SingleReqNew(NULL);
    /* A NULL CertID must not create a request entry. */
    ASSERT_TRUE(single == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    HITLS_OCSP_SingleReqFree(single);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_ADD_ITEM_TC001
 * @brief Transfer two distinct CertIDs and preserve insertion order.
 * @expect The request owns both entries and returns the original CertIDs.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_ADD_ITEM_TC001(void)
{
    HITLS_X509_Cert *ca = NULL, *a = NULL, *b = NULL;
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_OCSP_CertId *idA = NULL, *idB = NULL, *actual = NULL;
    HITLS_OCSP_CertId *borrowA = NULL, *borrowB = NULL;
    HITLS_OCSP_SingleReq *srA = NULL, *srB = NULL, *single = NULL;
    HITLS_OCSP_Req *req = NULL;
    uint32_t count = 99; /* 99: nonzero sentinel to confirm the count output is overwritten. */

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_CA, &ca), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_A, &a), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_B, &b), HITLS_PKI_SUCCESS);

    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(md != NULL);

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);

    idA = HITLS_OCSP_CertIdNewFromCert(md, a, ca);
    idB = HITLS_OCSP_CertIdNewFromCert(md, b, ca);
    ASSERT_TRUE(idA != NULL && idB != NULL);

    /* Keep borrowed addresses for order checks; clear owning pointers after ownership transfer. */
    borrowA = idA;
    borrowB = idB;
    srA = HITLS_OCSP_SingleReqNew(idA);
    srB = HITLS_OCSP_SingleReqNew(idB);
    ASSERT_TRUE(srA != NULL && srB != NULL);
    idA = NULL;
    idB = NULL;

    ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(srA, &actual), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(actual == borrowA);

    ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(srB, &actual), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(actual == borrowB);

    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(req, &count), HITLS_PKI_SUCCESS);
    ASSERT_EQ(count, 0);

    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_ADD_SINGLEREQ, srA, sizeof(srA)), HITLS_PKI_SUCCESS);
    srA = NULL;
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_ADD_SINGLEREQ, srB, sizeof(srB)), HITLS_PKI_SUCCESS);
    srB = NULL;
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(req, &count), HITLS_PKI_SUCCESS);
    /* 2: both inserted entries must remain in the list. */
    ASSERT_EQ(count, 2);

    /* Retrieve entries by index and check insertion order and original CertID addresses. */
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(req, 0, &single), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(single, &actual), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(actual == borrowA);

    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(req, 1, &single), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(single, &actual), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(actual == borrowB);

    HITLS_OCSP_ReqFree(NULL);
    HITLS_OCSP_SingleReqFree(NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

EXIT:
    HITLS_OCSP_ReqFree(req);
    HITLS_OCSP_SingleReqFree(srA);
    HITLS_OCSP_SingleReqFree(srB);
    HITLS_OCSP_CertIdFree(idA);
    HITLS_OCSP_CertIdFree(idB);
    CRYPT_EAL_MdFreeCtx(md);
    HITLS_X509_CertFree(a);
    HITLS_X509_CertFree(b);
    HITLS_X509_CertFree(ca);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_ADD_ITEM_TC002
 * @brief Accept entry 1024 and reject entry 1025 without taking ownership.
 * @expect Counts remain 1024 after rejection.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_ADD_ITEM_TC002(void)
{
    HITLS_X509_Cert *ca = NULL, *cert = NULL;
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_OCSP_CertId *id = NULL;
    HITLS_OCSP_SingleReq *single = NULL;
    HITLS_OCSP_Req *req = NULL;
    uint32_t i, count = 0;

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_CA, &ca), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_A, &cert), HITLS_PKI_SUCCESS);

    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(md != NULL);

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);

    /* Check entry counts below, at, and beyond the limit. */
    for (i = 0; i < 1025; i++) { /* 1025 attempts: the 1024-entry limit plus one rejected entry. */
        id = HITLS_OCSP_CertIdNewFromCert(md, cert, ca);
        ASSERT_TRUE(id != NULL);

        single = HITLS_OCSP_SingleReqNew(id);
        ASSERT_TRUE(single != NULL);
        id = NULL;

        /* The rejected 1025th entry remains owned by the caller. */
        if (i == 1024) { /* 1024: zero-based index of the first entry beyond the limit. */
            ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_ADD_SINGLEREQ, single, sizeof(single)),
                HITLS_OCSP_ERR_SINGLE_REQ_COUNT_EXCEEDED);
            ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(req, &count), HITLS_PKI_SUCCESS);
            ASSERT_EQ(count, 1024); /* 1024: maximum accepted request entries. */
        } else {
            ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_ADD_SINGLEREQ, single, sizeof(single)),
                HITLS_PKI_SUCCESS);
            single = NULL;

            /* Check successful insertion at 1023 and 1024 entries. */
            if (i == 1022 || i == 1023) { /* Zero-based indices 1022 and 1023 denote entries 1023 and 1024. */
                ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(req, &count), HITLS_PKI_SUCCESS);
                ASSERT_EQ(count, i + 1);
            }
        }
    }

EXIT:
    HITLS_OCSP_SingleReqFree(single);
    HITLS_OCSP_CertIdFree(id);
    HITLS_OCSP_ReqFree(req);
    CRYPT_EAL_MdFreeCtx(md);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(ca);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_GET_ITEM_TC002
 * @brief Reject indexes into an empty request and beyond a two-entry request.
 * @expect INVALID_PARAM and unchanged NULL output.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_GET_ITEM_TC002(Hex *der)
{
    HITLS_OCSP_Req *empty = NULL, *req = NULL;
    HITLS_OCSP_SingleReq *single = NULL;

    TestMemInit();

    empty = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(empty != NULL);

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), HITLS_PKI_SUCCESS);

    /* Reject empty-list and out-of-range indexes, leaving the output NULL. */
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(empty, 0, &single), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(single == NULL);

    /* 2: first invalid zero-based index in a two-entry request. */
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(req, 2, &single), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(single == NULL);

    /* UINT32_MAX: largest uint32_t index, outside the request list. */
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(req, UINT32_MAX, &single), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(single == NULL);

EXIT:
    HITLS_OCSP_ReqFree(empty);
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_ADD_ITEM_TC003
 * @brief Require an exact pointer size for ADD_SINGLEREQ.
 * @expect Rejected lengths leave the count and ownership unchanged.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_ADD_ITEM_TC003(void)
{
    HITLS_OCSP_SingleReq *single = NULL;
    HITLS_OCSP_Req *req = NULL;
    uint32_t count = 0;

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);

    /* Use a non-NULL placeholder; invalid lengths are rejected before accessing the entry. */
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_ADD_SINGLEREQ, &single, 0), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_ADD_SINGLEREQ, &single, sizeof(single) - 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_ADD_SINGLEREQ, &single, sizeof(single) + 1),
        HITLS_OCSP_ERR_INVALID_PARAM);

    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(req, &count), 0);
    ASSERT_EQ(count, 0);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_GET_NONCE_TC001
 * @brief Require exactly sizeof(BSL_Buffer) for nonce output.
 * @expect Invalid lengths leave all output bytes unchanged.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_GET_NONCE_TC001(void)
{
    HITLS_OCSP_Req *req = NULL;
    /* 2 buffers: storage for valid output plus the oversized-length test. */
    BSL_Buffer output[2];
    uint8_t expected[sizeof(output)], nonce = 1;

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);

    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, &nonce, sizeof(nonce)), 0);

    memset(output, 0xa5, sizeof(output)); /* 0xa5: sentinel byte used to detect output modification. */
    memset(expected, 0xa5, sizeof(expected)); /* 0xa5: sentinel byte used to detect output modification. */

    /* Require the exact output structure size and leave the buffer unchanged on failure. */
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, output, 0), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(memcmp(output, expected, sizeof(output)), 0);

    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, output, sizeof(BSL_Buffer) - 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(memcmp(output, expected, sizeof(output)), 0);

    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, output, sizeof(BSL_Buffer) + 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(memcmp(output, expected, sizeof(output)), 0);

    /* The exact structure size succeeds without touching the following buffer. */
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, output, sizeof(output[0])), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("nonce", output[0].data, output[0].dataLen, &nonce, sizeof(nonce));
    ASSERT_EQ(memcmp(&output[1], expected + sizeof(output[0]), sizeof(output[1])), 0);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_CTRL_TC001
 * @brief Reject an unknown request command.
 * @expect CMD_UNSUPPORT.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_CTRL_TC001(void)
{
    HITLS_OCSP_Req *req = NULL;
    uint32_t value = 0;

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);

    /* Unknown control commands must return command-not-supported. */
    /* 0x7fffffff: command value outside the supported enum. */
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, 0x7fffffff, &value, sizeof(value)), HITLS_OCSP_ERR_CMD_UNSUPPORT);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SET_NONCE_TC001
 * @brief Generate boundary-size nonces and copy explicit input.
 * @expect Exact bytes and lengths; input mutation does not change the nonce.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SET_NONCE_TC001(void)
{
    HITLS_OCSP_Req *req = NULL;
    BSL_Buffer out = {0};
    uint8_t input[128], expected[128]; /* 128 bytes: maximum supported nonce length. */
    uint32_t i;

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);
    for (i = 0; i < sizeof(expected); i++) {
        expected[i] = (uint8_t)i;
    }

    /* Fix random output to check default, minimum, and maximum nonce lengths. */
    STUB_REPLACE(CRYPT_EAL_Randbytes, FixedRandom);

    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, NULL, 0), 0);
    ASSERT_EQ(g_randLen, 32); /* 32 bytes: default generated nonce length. */
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, &out, sizeof(out)), 0);
    /* 32 bytes: default generated nonce length. */
    ASSERT_COMPARE("default nonce", out.data, out.dataLen, expected, 32);

    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, NULL, 1), 0);
    ASSERT_EQ(g_randLen, 1);
    out = (BSL_Buffer){0};
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, &out, sizeof(out)), 0);
    ASSERT_COMPARE("minimum nonce", out.data, out.dataLen, expected, 1);

    /* 128 bytes: maximum supported nonce length. */
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, NULL, 128), 0);
    ASSERT_EQ(g_randLen, 128); /* 128 bytes: maximum supported nonce length. */
    out = (BSL_Buffer){0};
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, &out, sizeof(out)), 0);
    /* 128 bytes: maximum permitted OCSP nonce length. */
    ASSERT_COMPARE("maximum nonce", out.data, out.dataLen, expected, 128);
    STUB_RESTORE(CRYPT_EAL_Randbytes);

    /* Modify the caller's input to confirm the nonce stores a copy. */
    memcpy(input, expected, sizeof(input));
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, input, 1), 0);

    input[0] = 0xff; /* 0xff: replace the original 0x00 byte to check that the nonce was copied. */
    out = (BSL_Buffer){0};
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, &out, sizeof(out)), 0);
    ASSERT_COMPARE("copied nonce", out.data, out.dataLen, expected, 1);

    memcpy(input, expected, sizeof(input));
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, input, sizeof(input)), 0);
    out = (BSL_Buffer){0};
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, &out, sizeof(out)), 0);
    ASSERT_COMPARE("explicit maximum", out.data, out.dataLen, expected, sizeof(expected));

EXIT:
    STUB_RESTORE(CRYPT_EAL_Randbytes);
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SET_NONCE_TC002
 * @brief Reject invalid nonce pointer and length combinations.
 * @expect Exact parameter or nonce-length errors.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SET_NONCE_TC002(void)
{
    HITLS_OCSP_Req *req = NULL;
    uint8_t input[129] = {0}; /* 129 bytes: one byte above the 128-byte nonce limit. */

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);

    /* Check oversized generated nonces and zero-length or oversized explicit input. */
    /* 129 bytes: one byte above the 128-byte nonce limit. */
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, NULL, 129), HITLS_X509_ERR_EXT_OCSP_NONCE_LEN);

    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, input, 0), HITLS_OCSP_ERR_INVALID_PARAM);

    /* 129 bytes: one byte above the 128-byte nonce limit. */
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, input, 129), HITLS_X509_ERR_EXT_OCSP_NONCE_LEN);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SET_NONCE_TC003
 * @brief Overwrite request nonces.
 * @expect Subsequent reads return only the new value.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SET_NONCE_TC003(Hex *first, Hex *second)
{
    HITLS_OCSP_Req *req = NULL;
    BSL_Buffer out = {0};

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);

    /* Set request nonces twice; reads must return the replacement value. */
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, first->x, first->len), 0);
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, &out, sizeof(out)), 0);
    ASSERT_COMPARE("first request nonce", out.data, out.dataLen, first->x, first->len);

    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, second->x, second->len), 0);
    out = (BSL_Buffer){0};
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, &out, sizeof(out)), 0);
    ASSERT_COMPARE("second request nonce", out.data, out.dataLen, second->x, second->len);

    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SET_NONCE_TC004
 * @brief Random-source failures preserve absent and existing nonces.
 * @expect Propagate the random error without changing nonce presence or content.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SET_NONCE_TC004(Hex *nonce)
{
    HITLS_OCSP_Req *req = NULL;
    BSL_Buffer out = {0};

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);

    STUB_REPLACE(CRYPT_EAL_Randbytes, FailedRandom);

    /* Random failure must leave the nonce absent. */
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, NULL, 0), CRYPT_MEM_ALLOC_FAIL);
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, &out, sizeof(out)), HITLS_X509_ERR_EXT_NOT_FOUND);
    BSL_ERR_ClearError();

    /* Explicit input bypasses randomness; a later random failure must preserve this value. */
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, nonce->x, nonce->len), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, NULL, 0), CRYPT_MEM_ALLOC_FAIL);
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, &out, sizeof(out)), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("preserved nonce", out.data, out.dataLen, nonce->x, nonce->len);

EXIT:
    STUB_RESTORE(CRYPT_EAL_Randbytes);
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_ROUND_TRIP_TC001
 * @brief Preserve unsigned request fields, entry order and canonical DER.
 * @expect Match the specified result and preserve ownership.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_ROUND_TRIP_TC001(Hex *der, int expectedCount, Hex *nonce)
{
    HITLS_OCSP_Req *req = NULL, *parsed = NULL, *generated = NULL;
    HITLS_OCSP_SingleReq *single = NULL;
    HITLS_OCSP_CertId *before = NULL, *after = NULL;
    BSL_Buffer output = {0}, reencoded = {0}, actualNonce = {0};
    BSL_Buffer generatedDer = {0};
    uint8_t expectedNonce[32]; /* 32 bytes: default generated Nonce length. */
    uint32_t count = 0, i;
    bool isSigned = true;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    /* Encode and parse again, then check entry order, nonce, and unsigned state. */
    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, req, &output), 0);
    ASSERT_COMPARE("canonical request", output.data, output.dataLen, der->x, der->len);

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &output, &parsed), 0);
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(parsed, &count), 0);
    ASSERT_EQ(count, expectedCount);

    for (i = 0; i < count; i++) {
        ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(req, i, &single), 0);
        ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(single, &before), 0);
        ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(parsed, i, &single), 0);
        ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(single, &after), 0);
        ASSERT_EQ(HITLS_OCSP_CertIdCmp(before, after), 0);
    }
    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(parsed, &isSigned), 0);
    ASSERT_TRUE(!isSigned);

    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, parsed, &reencoded), 0);
    ASSERT_COMPARE("reencoded", reencoded.data, reencoded.dataLen, der->x, der->len);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

    if (nonce->len == 0) {
        ASSERT_EQ(HITLS_OCSP_ReqCtrl(parsed, HITLS_OCSP_REQ_GET_NONCE, &actualNonce, sizeof(actualNonce)),
            HITLS_X509_ERR_EXT_NOT_FOUND);
        BSL_ERR_ClearError();

        /* Add a deterministic random Nonce to the absent-Nonce request, then encode and parse it. */
        for (i = 0; i < sizeof(expectedNonce); i++) {
            expectedNonce[i] = (uint8_t)i;
        }
        STUB_REPLACE(CRYPT_EAL_Randbytes, FixedRandom);
        ASSERT_EQ(HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_SET_NONCE, NULL, 0), 0);
        STUB_RESTORE(CRYPT_EAL_Randbytes);

        ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, req, &generatedDer), 0);
        ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &generatedDer, &generated), 0);
        ASSERT_EQ(HITLS_OCSP_ReqCtrl(generated, HITLS_OCSP_REQ_GET_NONCE, &actualNonce, sizeof(actualNonce)), 0);
        ASSERT_COMPARE("generated nonce", actualNonce.data, actualNonce.dataLen, expectedNonce, sizeof(expectedNonce));
    } else {
        ASSERT_EQ(HITLS_OCSP_ReqCtrl(parsed, HITLS_OCSP_REQ_GET_NONCE, &actualNonce, sizeof(actualNonce)), 0);
        ASSERT_COMPARE("nonce", actualNonce.data, actualNonce.dataLen, nonce->x, nonce->len);
    }

EXIT:
    STUB_RESTORE(CRYPT_EAL_Randbytes);
    BSL_SAL_Free(generatedDer.data);
    HITLS_OCSP_ReqFree(generated);
    BSL_SAL_Free(output.data);
    BSL_SAL_Free(reencoded.data);
    HITLS_OCSP_ReqFree(req);
    HITLS_OCSP_ReqFree(parsed);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_PARSE_TC001
 * @brief Reject unsupported format and zero-length request data.
 * @expect Exact errors and NULL output for both invalid inputs.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_PARSE_TC001(Hex *der)
{
    HITLS_OCSP_Req *req = NULL;
    BSL_Buffer input = {der->x, der->len};

    TestMemInit();

    /* -1: unsupported encoding format; the DER itself is valid. */
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(-1, &input, &req), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(req == NULL);

    input.dataLen = 0;
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &input, &req), BSL_ASN1_ERR_DECODE_LEN);
    ASSERT_TRUE(req == NULL);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_PARSE_TC002
 * @brief Reject malformed request DER from each input group.
 * @expect Return the specified error and leave the output NULL.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_PARSE_TC002(Hex *der, int expectedRet)
{
    HITLS_OCSP_Req *req = NULL;

    TestMemInit();

    /* Each data group isolates a DER defect and specifies its exact error. */
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), expectedRet);
    ASSERT_TRUE(req == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), expectedRet);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_ROUND_TRIP_TC002
 * @brief Preserve DER length boundaries and unknown noncritical extensions.
 * @expect Match the specified result and preserve ownership.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_ROUND_TRIP_TC002(Hex *reqDer)
{
    HITLS_OCSP_Req *req = NULL;
    BSL_Buffer reqOut = {0};

    TestMemInit();

    /* Preserve the complete request, including length encodings and unknown extensions. */
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)reqDer, &req), 0);

    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, req, &reqOut), 0);
    ASSERT_COMPARE("request", reqOut.data, reqOut.dataLen, reqDer->x, reqDer->len);

    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

EXIT:
    BSL_SAL_Free(reqOut.data);
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */



/**
 * @test SDV_PKI_OCSP_REQ_PARSE_TC003
 * @brief Enforce the parsed entry limit.
 * @expect Match the specified result and preserve ownership.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_PARSE_TC003(char *path, int expectedRet, int expectedCount)
{
    HITLS_OCSP_Req *req = NULL;
    BSL_Buffer input = {0};
    uint32_t count = 0;

    TestMemInit();

    ASSERT_EQ(BSL_SAL_ReadFile(path, &input.data, &input.dataLen), BSL_SUCCESS);

    /* Check parsed entry limits: verify counts on success and NULL output on failure. */
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &input, &req), expectedRet);
    if (expectedRet == HITLS_PKI_SUCCESS) {
        ASSERT_TRUE(req != NULL);

        ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(req, &count), 0);
        ASSERT_EQ(count, expectedCount);
        ASSERT_EQ(BSL_ERR_GetLastError(), 0);
    } else {
        ASSERT_TRUE(req == NULL);
    }

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_SAL_Free(input.data);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_ENCODE_TC001
 * @brief Reject invalid encoder arguments without changing the output.
 * @expect Match the specified result and preserve ownership.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_ENCODE_TC001(void)
{
    HITLS_OCSP_Req *obj = NULL;
    BSL_Buffer output = {0};
    uint8_t sentinel = 0xa5; /* 0xa5: sentinel byte used to detect output modification. */
    BSL_Buffer occupied = {&sentinel, 1};

    TestMemInit();

    obj = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(obj != NULL);

    /* Reject invalid arguments and preserve the existing output buffer. */
    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, NULL, &output), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_TRUE(output.data == NULL);
    ASSERT_EQ(output.dataLen, 0);

    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, obj, NULL), HITLS_OCSP_ERR_NULL_POINTER);

    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, obj, &occupied), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(occupied.data == &sentinel);
    ASSERT_EQ(occupied.dataLen, 1);
    ASSERT_EQ(sentinel, 0xa5); /* 0xa5: sentinel byte used to detect output modification. */

    /* -1: unsupported encoding format. */
    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(-1, obj, &output), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(output.data == NULL);
    ASSERT_EQ(output.dataLen, 0);

EXIT:
    BSL_SAL_Free(output.data);
    HITLS_OCSP_ReqFree(obj);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_PARSE_TC004
 * @brief Reject invalid parser arguments without replacing existing output.
 * @expect Match the specified result and preserve ownership.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_PARSE_TC004(void)
{
    HITLS_OCSP_Req *obj = NULL, *existing = NULL, *saved = NULL;
    uint8_t placeholder = 0;
    BSL_Buffer input = {&placeholder, sizeof(placeholder)}, noData = {NULL, sizeof(placeholder)};

    TestMemInit();

    existing = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(existing != NULL);
    saved = existing;

    /* Argument checks reject these inputs before decoding the placeholder byte. */
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, NULL, &obj), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_TRUE(obj == NULL);

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &noData, &obj), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_TRUE(obj == NULL);

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &input, NULL), HITLS_OCSP_ERR_NULL_POINTER);

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &input, &existing), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(existing == saved);


EXIT:
    HITLS_OCSP_ReqFree(obj);
    HITLS_OCSP_ReqFree(existing);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SIGN_TC001
 * @brief Reject a second signature and retain the first valid signature.
 * @expect ALREADY_SIGNED and successful verification of the original request.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SIGN_TC001(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_OCSP_Req *req = NULL;
    bool signedFlag = true;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, cert, BSL_LIST_POS_END), 0);

    /* Check the first signature changes state and remains valid after re-signing is rejected. */
    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(req, &signedFlag), 0);
    ASSERT_TRUE(!signedFlag);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), 0);
    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(req, &signedFlag), 0);
    ASSERT_TRUE(signedFlag);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), HITLS_OCSP_ERR_ALREADY_SIGNED);
    BSL_ERR_ClearError();
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, certs, NULL, HITLS_OCSP_VFY_TRUSTOTHER), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SIGN_TC002
 * @brief Sign, encode, parse and verify each configured signature algorithm.
 * @expect Fields, algorithm parameters, embedded certificates and signature survive roundtrip.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SIGN_TC002(Hex *unsignedDer, int alg, int parameter, int md, int prehash,
    int pss, int flags, Hex *expectedAlg,
    char *keyFile, char *certFile, char *caFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL, *external = NULL, *ca = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_OCSP_Req *req = NULL, *parsed = NULL;
    HITLS_OCSP_SingleReq *single = NULL;
    HITLS_OCSP_CertId *before = NULL, *after = NULL;
    BSL_Buffer der = {0}, again = {0}, certDer = {0};
    BSL_Buffer oldNonce = {0}, newNonce = {0};
    HITLS_X509_SignAlgParam param = {.algId = BSL_CID_RSASSAPSS,
        /* 32: RSA-PSS salt length in bytes, matching SHA-256. */
        .rsaPss = {.mdId = CRYPT_MD_SHA256, .mgfId = CRYPT_MD_SHA256, .saltLen = 32}};
    bool signedFlag = false;
    uint32_t count = 0, parsedCount = 0, i;
    int32_t nonceRet;
    int64_t verifyTime = 1793016000; /* 1793016000: fixed verification time, 2026-10-26 12:00:00 UTC. */

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    if (alg == CRYPT_PKEY_XMSS || alg == CRYPT_PKEY_XMSSMT) {
        /* Stateful keys must not reuse a saved signing index. */
        ASSERT_TRUE(NewKey(alg, parameter, prehash, &key));
        ASSERT_TRUE(NewSigner(key, key, md, &cert));
    } else {
        ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    }
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &certDer), 0);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &certDer, &external), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)unsignedDer, &req), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(certs != NULL && store != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, external, BSL_LIST_POS_END), 0);
    if (caFile[0] != '\0') {
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, caFile, &ca), 0);
    }
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
        ca != NULL ? ca : external, 0), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);

    /* Sign each algorithm vector, release the caller's certificate reference, and check encoding still succeeds. */
    ASSERT_EQ(HITLS_OCSP_ReqSign(md, key, pss ? &param : NULL, cert, NULL, req, flags), 0);
    HITLS_X509_CertFree(cert);
    cert = NULL;
    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, req, &der), 0);

    /* Independently check algorithm identifiers, requestorName, and certificate inclusion rules. */
    ASSERT_TRUE(CheckSignedDer(der, expectedAlg, external, flags));

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &der, &parsed), 0);
    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(parsed, &signedFlag), 0);
    ASSERT_TRUE(signedFlag);

    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(req, &count), 0);
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(parsed, &parsedCount), 0);
    ASSERT_EQ(parsedCount, count);

    for (i = 0; i < count; i++) {
        ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(req, i, &single), 0);
        ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(single, &before), 0);
        ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(parsed, i, &single), 0);
        ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(single, &after), 0);
        ASSERT_EQ(HITLS_OCSP_CertIdCmp(before, after), 0);
    }
    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, parsed, &again), 0);
    ASSERT_COMPARE("signed DER", again.data, again.dataLen, der.data, der.dataLen);

    ASSERT_EQ(HITLS_OCSP_ReqVerify(parsed, certs, store, 0), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

    nonceRet = HITLS_OCSP_ReqCtrl(req, HITLS_OCSP_REQ_GET_NONCE, &oldNonce, sizeof(oldNonce));
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(parsed, HITLS_OCSP_REQ_GET_NONCE, &newNonce, sizeof(newNonce)), nonceRet);
    if (nonceRet == HITLS_PKI_SUCCESS) {
        ASSERT_COMPARE("nonce", newNonce.data, newNonce.dataLen, oldNonce.data, oldNonce.dataLen);
    } else {
        ASSERT_EQ(nonceRet, HITLS_X509_ERR_EXT_NOT_FOUND);
    }

EXIT:
    HITLS_OCSP_ReqFree(parsed);
    HITLS_OCSP_ReqFree(req);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(external);
    HITLS_X509_CertFree(ca);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_SAL_Free(der.data);
    BSL_SAL_Free(again.data);
    BSL_SAL_Free(certDer.data);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SIGN_TC003
 * @brief Reject invalid signing arguments and keep the unsigned state.
 * @expect Exact argument, flags and empty-request errors.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SIGN_TC003(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_Req *req = NULL, *empty = NULL;
    bool signedFlag = true;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    empty = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(empty != NULL);

    /* Check invalid flags, empty requests, and NULL arguments; failures must leave requests unsigned. */
    /* 0x80000000: unsupported flag bit 31. */
    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0x80000000),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(req, &signedFlag), 0);
    ASSERT_TRUE(!signedFlag);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, empty, 0), HITLS_OCSP_ERR_EMPTY_REQUEST);

    signedFlag = true;
    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(empty, &signedFlag), 0);
    ASSERT_TRUE(!signedFlag);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, NULL, NULL, cert, NULL, req, 0), HITLS_OCSP_ERR_NULL_POINTER);

    signedFlag = true;
    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(req, &signedFlag), 0);
    ASSERT_TRUE(!signedFlag);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, NULL, NULL, req, 0), HITLS_OCSP_ERR_NULL_POINTER);

    signedFlag = true;
    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(req, &signedFlag), 0);
    ASSERT_TRUE(!signedFlag);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, NULL, 0), HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    HITLS_OCSP_ReqFree(empty);
    HITLS_OCSP_ReqFree(req);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SIGN_TC004
 * @brief Reject a same-algorithm private key that does not match the signer certificate.
 * @expect Request signing return the independently checked pair error.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SIGN_TC004(Hex *der, char *otherKeyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *keyB = NULL, *publicKey = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_Req *req = NULL;
    bool signedFlag = true;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, otherKeyFile,
        NULL, 0, &keyB), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_PUBKEY, &publicKey, 0), 0);

    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(publicKey, keyB), CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE);

    /* Use a mismatched key of the same algorithm; request signing must fail. */
    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, keyB, NULL, cert, NULL, req, 0),
        CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE);
    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(req, &signedFlag), 0);
    ASSERT_TRUE(!signedFlag);

EXIT:
    HITLS_OCSP_ReqFree(req);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(publicKey);
    CRYPT_EAL_PkeyFreeCtx(keyB);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SIGN_TC005
 * @brief Reject a matching SM2 key and signer certificate.
 * @expect ALG_UNSUPPORT from request signing.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SIGN_TC005(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_Req *req = NULL;
    bool signedFlag = true;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    /* OCSP must reject SM2 signing even when the key matches the certificate. */
    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SM3, key, NULL, cert, NULL, req, 0), HITLS_X509_ERR_ALG_UNSUPPORT);
    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(req, &signedFlag), 0);
    ASSERT_TRUE(!signedFlag);

EXIT:
    HITLS_OCSP_ReqFree(req);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SIGN_TC006
 * @brief TBS encoding failure leaves the request unsigned.
 * @expect The injected error and unsigned request state.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SIGN_TC006(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_Req *req = NULL;
    bool signedFlag = true;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    g_injected = false;

    /* Inject TBS encoding failure; check the request remains unsigned. */
    STUB_REPLACE(BSL_ASN1_EncodeTemplate, FailTbs);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), BSL_MALLOC_FAIL);
    STUB_RESTORE(BSL_ASN1_EncodeTemplate);
    ASSERT_TRUE(g_injected);

    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(req, &signedFlag), 0);
    ASSERT_TRUE(!signedFlag);

EXIT:
    STUB_RESTORE(BSL_ASN1_EncodeTemplate);
    HITLS_OCSP_ReqFree(req);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SIGN_TC007
 * @brief Signing failure leaves the request unsigned.
 * @expect The injected error and unsigned request state.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SIGN_TC007(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_Req *req = NULL;
    bool signedFlag = true;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    g_injected = false;

    /* Inject signing failure; check the request remains unsigned. */
    STUB_REPLACE(CRYPT_EAL_PkeySign, FailSign);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), BSL_MALLOC_FAIL);
    STUB_RESTORE(CRYPT_EAL_PkeySign);
    ASSERT_TRUE(g_injected);

    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(req, &signedFlag), 0);
    ASSERT_TRUE(!signedFlag);

EXIT:
    STUB_RESTORE(CRYPT_EAL_PkeySign);
    HITLS_OCSP_ReqFree(req);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SIGN_TC008
 * @brief Check certificate-list allocation failure and reference rollback.
 * @expect The injected error, unsigned state, preserved entries and certificate references.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SIGN_TC008(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_Req *req = NULL;
    int32_t refsBefore = 0, refsAfter = 0;
    bool signedFlag = true;
    uint32_t count = 0;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_REF_UP, &refsBefore, sizeof(refsBefore)), 0);
    HITLS_X509_CertFree(cert);
    g_injected = false;

    /* Inject certificate-list allocation failure; check state, entry count, and certificate references. */
    STUB_REPLACE(BSL_LIST_New, FailList);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), BSL_MALLOC_FAIL);
    STUB_RESTORE(BSL_LIST_New);
    ASSERT_TRUE(g_injected);

    ASSERT_EQ(HITLS_OCSP_ReqIsSigned(req, &signedFlag), 0);
    ASSERT_TRUE(!signedFlag);

    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(req, &count), 0);
    ASSERT_EQ(count, 1);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_REF_UP, &refsAfter, sizeof(refsAfter)), 0);
    HITLS_X509_CertFree(cert);
    ASSERT_EQ(refsAfter, refsBefore);


EXIT:
    STUB_RESTORE(BSL_LIST_New);
    HITLS_OCSP_ReqFree(req);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_SIGN_TC009
 * @brief Rebuild and sign the existing suite's fixed TBSRequest.
 * @expect TBS bytes match the independent fixture.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SIGN_TC009(Hex *unsignedDer, Hex *certDer, Hex *keyDer, Hex *expectedTbs)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_X509_Cert *cert = NULL;
    CRYPT_EAL_PkeyCtx *key = NULL;
    BSL_Buffer encoded = {0}, cursor = {0}, outer = {0}, tbs = {0};
    uint8_t tag = 0;
    uint8_t *start = NULL;
    uint32_t length = 0;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)certDer, &cert), 0);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_ECC, (BSL_Buffer *)keyDer, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)unsignedDer, &req), 0);

    /* Compare the signed request's TBS with the independent fixture. */
    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), 0);

    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, req, &encoded), 0);

    cursor = encoded;
    ASSERT_TRUE(ReadTlv(&cursor, &tag, &outer));

    start = outer.data;
    length = outer.dataLen;
    ASSERT_TRUE(ReadTlv(&outer, &tag, &tbs));
    length -= outer.dataLen;
    ASSERT_COMPARE("fixed TBSRequest", start, length, expectedTbs->x, expectedTbs->len);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

EXIT:
    BSL_SAL_Free(encoded.data);
    HITLS_OCSP_ReqFree(req);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_VERIFY_TC001
 * @brief Reject signature, nonce and CertID tampering.
 * @details certs: matching signer certificate; store: NULL (TRUSTOTHER).
 * Embedded: the same signer certificate; RSA and Composite ECDSA inputs only.
 * @expect Original verification succeeds; each parsable mutation returns SIGN_VERIFY.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_VERIFY_TC001(Hex *unsignedDer, int alg, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_OCSP_Req *req = NULL, *changed = NULL;
    BSL_Buffer der = {0};
    BSL_Buffer cursor = {0}, outer = {0}, tbs = {0}, wrapper = {0}, signature = {0}, value = {0};
    uint8_t tag = 0;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)unsignedDer, &req), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, cert, BSL_LIST_POS_END), 0);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), 0);

    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, req, &der), 0);

    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, certs, NULL, HITLS_OCSP_VFY_TRUSTOTHER), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

    cursor = der;
    ASSERT_TRUE(ReadTlv(&cursor, &tag, &outer));
    ASSERT_TRUE(ReadTlv(&outer, &tag, &tbs));
    ASSERT_TRUE(ReadTlv(&outer, &tag, &wrapper));
    ASSERT_TRUE(ReadTlv(&wrapper, &tag, &signature));
    ASSERT_TRUE(ReadTlv(&signature, &tag, &value));
    ASSERT_TRUE(ReadTlv(&signature, &tag, &value));
    ASSERT_EQ(tag, 3); /* 3 (0x03): ASN.1 BIT STRING. */
    ASSERT_TRUE(value.dataLen > 1);

    /* Flip only a signature bit; parsing must succeed and verification must fail. */
    value.data[1] ^= 1; /* Offset 1 skips the BIT STRING unused-bit count; XOR 1 flips one signature bit. */
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &der, &changed), 0);

    ASSERT_EQ(HITLS_OCSP_ReqVerify(changed, certs, NULL, HITLS_OCSP_VFY_TRUSTOTHER), HITLS_OCSP_ERR_SIGN_VERIFY);
    HITLS_OCSP_ReqFree(changed);
    changed = NULL;
    value.data[1] ^= 1; /* Offset 1 skips the BIT STRING unused-bit count; XOR 1 flips one signature bit. */
    BSL_ERR_ClearError();

    /* Restore the first component, then tamper with the other composite signature component. */
    if (alg == CRYPT_PKEY_COMPOSITE) {
        /* XOR 1 flips the low bit of the last byte; applying it again restores the byte. */
        value.data[value.dataLen - 1] ^= 1;
        ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &der, &changed), 0);

        ASSERT_EQ(HITLS_OCSP_ReqVerify(changed, certs, NULL, HITLS_OCSP_VFY_TRUSTOTHER), HITLS_OCSP_ERR_SIGN_VERIFY);
        HITLS_OCSP_ReqFree(changed);
        changed = NULL;

        /* XOR 1 flips the low bit of the last byte; applying it again restores the byte. */
        value.data[value.dataLen - 1] ^= 1;
        BSL_ERR_ClearError();
    }

    ASSERT_TRUE(ReadTlv(&tbs, &tag, &value));
    ASSERT_EQ(tag, 0xa1); /* 0xa1: constructed context-specific tag [1]. */
    ASSERT_TRUE(ReadTlv(&tbs, &tag, &value));
    ASSERT_EQ(tag, 0x30); /* 0x30: constructed ASN.1 SEQUENCE. */
    /* Check CertID tampering once with RSA; keep the request DER structurally valid. */
    if (alg == CRYPT_PKEY_RSA) {
        cursor = value; /* requestList contents. */
        ASSERT_TRUE(ReadTlv(&cursor, &tag, &wrapper)); /* Request. */
        ASSERT_TRUE(ReadTlv(&wrapper, &tag, &signature)); /* CertID. */
        ASSERT_TRUE(ReadTlv(&signature, &tag, &wrapper)); /* AlgorithmIdentifier. */
        ASSERT_TRUE(ReadTlv(&signature, &tag, &wrapper)); /* issuerNameHash. */
        ASSERT_TRUE(wrapper.dataLen > 0);

        wrapper.data[0] ^= 1;
        ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &der, &changed), 0);
        ASSERT_EQ(HITLS_OCSP_ReqVerify(changed, NULL, NULL, 0), HITLS_OCSP_ERR_SIGN_VERIFY);
        HITLS_OCSP_ReqFree(changed);
        changed = NULL;
        wrapper.data[0] ^= 1;
        BSL_ERR_ClearError();
    }

    ASSERT_TRUE(ReadTlv(&tbs, &tag, &wrapper));
    ASSERT_EQ(tag, 0xa2); /* 0xa2: constructed context-specific tag [2]. */
    ASSERT_TRUE(ReadTlv(&wrapper, &tag, &signature));
    ASSERT_TRUE(ReadTlv(&signature, &tag, &wrapper));
    ASSERT_TRUE(ReadTlv(&wrapper, &tag, &value));
    ASSERT_EQ(tag, 6); /* 6 (0x06): ASN.1 OBJECT IDENTIFIER. */
    ASSERT_TRUE(ReadTlv(&wrapper, &tag, &signature));
    ASSERT_EQ(tag, 4); /* 4 (0x04): ASN.1 OCTET STRING. */
    ASSERT_TRUE(ReadTlv(&signature, &tag, &value));
    ASSERT_EQ(tag, 4); /* 4 (0x04): ASN.1 OCTET STRING. */
    ASSERT_EQ(value.dataLen, 32); /* 32 bytes: nonce length in the signed request fixture. */

    /* Change only the nonce in TBS and check the original signature is no longer valid. */
    /* XOR 1 flips the low bit of the last byte; applying it again restores the byte. */
    value.data[value.dataLen - 1] ^= 1;
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &der, &changed), 0);

    ASSERT_EQ(HITLS_OCSP_ReqVerify(changed, certs, NULL, HITLS_OCSP_VFY_TRUSTOTHER), HITLS_OCSP_ERR_SIGN_VERIFY);

EXIT:
    HITLS_OCSP_ReqFree(changed);
    HITLS_OCSP_ReqFree(req);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_SAL_Free(der.data);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_VERIFY_TC002
 * @brief Reject an unsigned request.
 * @details certs/store: NULL; request: unsigned, with no embedded certificates.
 * @expect The exact verification result.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_VERIFY_TC002(void)
{
    HITLS_OCSP_Req *req = NULL;

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);

    /* Unsigned requests are rejected before signer lookup. */
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, NULL, NULL, 0), HITLS_OCSP_ERR_NOT_SIGNED);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_VERIFY_TC003
 * @brief Reject mathematically valid signatures with DNS or URI requestorName.
 * @details certs/store: c01 root CA; embedded: none.
 * requestorName: DNS or URI, rejected before signer lookup.
 * @expect REQUESTOR_NAME_UNSUPPORT.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_VERIFY_TC003(Hex *der)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_List *certs = NULL;
    int64_t verifyTime = 1793016000; /* 1793016000: fixed verification time, 2026-10-26 12:00:00 UTC. */

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_CA, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    store = HITLS_X509_StoreCtxNew();
    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store != NULL && certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, cert, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, cert, 0), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);

    /* The signature is valid, but DNS and URI requestorName types are unsupported. */
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, certs, store, 0), HITLS_OCSP_ERR_REQUESTOR_NAME_UNSUPPORT);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(cert);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_VERIFY_TC004
 * @brief Use the embedded signer when external candidates do not contain it.
 * @details certs: unrelated c01 root CA only; store: RSA signer CA.
 * Embedded: matching RSA signer CA, used after external lookup finds no match.
 * @expect The exact verification result.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_VERIFY_TC004(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL, *other = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_OCSP_Req *req = NULL;
    int64_t verifyTime = 1793016000; /* 1793016000: fixed verification time, 2026-10-26 12:00:00 UTC. */

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_CA, &other), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(certs != NULL && store != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, other, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, cert, 0), 0);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

    /* Use the embedded signer when no external candidate matches. */
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, certs, store, 0), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(other);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_VERIFY_TC005
 * @brief Reject requests with no available signer.
 * @details certs: unrelated c01 root CA only; store: RSA signer CA.
 * Embedded: none (NOCERTS); the store is not a signer candidate list.
 * @expect The exact verification result.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_VERIFY_TC005(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL, *other = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_OCSP_Req *req = NULL;
    int64_t verifyTime = 1793016000; /* 1793016000: fixed verification time, 2026-10-26 12:00:00 UTC. */

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_CA, &other), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(certs != NULL && store != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, other, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, cert, 0), 0);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, HITLS_OCSP_SIGN_NOCERTS), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

    /* Without embedded certificates or a matching external candidate, signer lookup must fail. */
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, certs, store, 0), HITLS_OCSP_ERR_SIGNER_NOT_FOUND);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(other);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_VERIFY_TC006
 * @brief NOINTERN excludes the embedded signer.
 * @details certs: unrelated c01 root CA only; store: RSA signer CA.
 * Embedded: matching RSA signer CA, excluded by NOINTERN.
 * @expect The exact verification result.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_VERIFY_TC006(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL, *other = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_OCSP_Req *req = NULL;
    int64_t verifyTime = 1793016000; /* 1793016000: fixed verification time, 2026-10-26 12:00:00 UTC. */

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_CA, &other), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(certs != NULL && store != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, other, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, cert, 0), 0);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

    /* NOINTERN excludes embedded candidates; no external match must fail verification. */
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, certs, store, HITLS_OCSP_VFY_NOINTERN), HITLS_OCSP_ERR_SIGNER_NOT_FOUND);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(other);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_VERIFY_TC007
 * @brief TRUSTOTHER accepts an external signer without a store.
 * @details certs: matching RSA signer CA; store: NULL, then unrelated c01 root CA.
 * Embedded: the same RSA signer CA; TRUSTOTHER trusts the external match.
 * @expect The exact verification result.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_VERIFY_TC007(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL, *other = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_OCSP_Req *req = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, cert, BSL_LIST_POS_END), 0);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

    /* TRUSTOTHER permits direct trust of an external signer without a store. */
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, certs, NULL, HITLS_OCSP_VFY_TRUSTOTHER), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

    /* TRUSTOTHER also bypasses an unrelated trust store for the external signer. */
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_CA, &other), 0);
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, other, 0), 0);
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, certs, store, HITLS_OCSP_VFY_TRUSTOTHER), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(other);
    HITLS_OCSP_ReqFree(req);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_VERIFY_TC008
 * @brief TRUSTOTHER does not trust an embedded-only signer.
 * @details certs/store: NULL; embedded: matching RSA signer CA only.
 * TRUSTOTHER does not exempt an embedded signer from chain validation.
 * @expect The exact verification result.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_VERIFY_TC008(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_Req *req = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

    /* TRUSTOTHER still requires a trust store for an embedded-only signer. */
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, NULL, NULL, HITLS_OCSP_VFY_TRUSTOTHER), HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    HITLS_OCSP_ReqFree(req);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_VERIFY_TC009
 * @brief Ordinary verification requires a store.
 * @details certs: matching RSA signer CA; store: NULL; embedded: the same signer CA.
 * No trust flags are set, so a store is required.
 * @expect The exact verification result.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_VERIFY_TC009(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_OCSP_Req *req = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, cert, BSL_LIST_POS_END), 0);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

    /* Ordinary verification requires a trust store. */
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, certs, NULL, 0), HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_VERIFY_TC010
 * @brief Reject unknown verification flags.
 * @details certs/store: NULL; request: unsigned, with no embedded certificates.
 * The unknown flag is rejected before signer lookup.
 * @expect The exact verification result.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_VERIFY_TC010(void)
{
    HITLS_OCSP_Req *req = NULL;

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);

    /* Unknown flags are rejected before signature and signer checks. */
    /* 0x80000000: unsupported flag bit 31. */
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, NULL, NULL, 0x80000000), HITLS_OCSP_ERR_INVALID_PARAM);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_VERIFY_TC011
 * @brief Propagate the independently checked chain error.
 * @details certs: matching RSA signer CA; store: empty (no trusted CA).
 * Embedded: the same signer CA; its self-signed chain is untrusted.
 * @expect The exact verification result.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_VERIFY_TC011(Hex *der, char *keyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_OCSP_Req *req = NULL;
    int64_t verifyTime = 1793016000; /* 1793016000: fixed verification time, 2026-10-26 12:00:00 UTC. */
    int32_t chainRet;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(certs != NULL && store != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, cert, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, req, 0), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

    chainRet = HITLS_X509_CertVerify(store, certs);
    ASSERT_EQ(chainRet, HITLS_X509_ERR_VFY_SELF_ISSUED_CERT_IN_CHAIN);

    /* OCSP verification must propagate the independently observed chain error. */
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, certs, store, 0), chainRet);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_VERIFY_TC012
 * @brief Verify externally generated HSS/LMS requests.
 * @details certs: unrelated c01 root CA only; store: the matching c04/c05 HSS root CA.
 * Embedded: the matching HSS root CA.
 * @expect Verification succeeds with the embedded signer.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_VERIFY_TC012(char *certFile, Hex *der)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_X509_Cert *cert = NULL, *other = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_List *certs = NULL;
    int64_t verifyTime = 1793016000; /* 1793016000: fixed verification time, 2026-10-26 12:00:00 UTC. */

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_CA, &other), 0);

    store = HITLS_X509_StoreCtxNew();
    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store != NULL && certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, other, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, cert, 0), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &req), 0);

    /* Verify the external HSS request using its embedded signer. */
    ASSERT_EQ(HITLS_OCSP_ReqVerify(req, certs, store, 0), 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(other);
    BSL_ERR_ClearError();
}
/* END_CASE */

/* ---------------------------------------------------------------------------
 * Hand-built DER fixtures for the parse limits that have no writer path.
 * ------------------------------------------------------------------------- */

/* One Request: Request { reqCert }, 62 bytes. */
static const uint8_t g_ocspTestSingleReqDer[] = {
    0x30, 0x3C,
    0x30, 0x3A,
        0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00,
        0x04, 0x14, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        0x04, 0x14, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
        0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
        0x02, 0x01, 0x01,
};

/* 1.2.3 as the OID of every synthetic RDN. */
static const uint8_t g_ocspTestRdnDer[] = {
    0x31, 0x09, 0x30, 0x07, 0x06, 0x02, 0x2A, 0x03, 0x0C, 0x01, 0x61,
};

static uint32_t OcspDerLenSize(uint32_t len)
{
    if (len < 0x80) { /* 0x80: short-form limit. */
        return 1;
    }
    if (len <= 0xFF) { /* 0xFF: one length octet. */
        return 2;
    }
    if (len <= 0xFFFF) { /* 0xFFFF: two length octets. */
        return 3;
    }
    /* DER requires the shortest length form, so three octets up to 0xFFFFFF. */
    return (len <= 0xFFFFFF) ? 4 : 5;
}

static uint32_t OcspEncodeDerLen(uint32_t len, uint8_t *out)
{
    uint32_t size = OcspDerLenSize(len);
    if (size == 1) {
        out[0] = (uint8_t)len;
    } else if (size == 2) { /* 2: 0x81 + one octet. */
        out[0] = 0x81;
        out[1] = (uint8_t)len;
    } else if (size == 3) { /* 3: 0x82 + two octets. */
        out[0] = 0x82;
        out[1] = (uint8_t)(len >> 8);
        out[2] = (uint8_t)len;
    } else if (size == 4) { /* 4: 0x83 + three octets. */
        out[0] = 0x83;
        out[1] = (uint8_t)(len >> 16);
        out[2] = (uint8_t)(len >> 8);
        out[3] = (uint8_t)len;
    } else {
        out[0] = 0x84;
        out[1] = (uint8_t)(len >> 24);
        out[2] = (uint8_t)(len >> 16);
        out[3] = (uint8_t)(len >> 8);
        out[4] = (uint8_t)len;
    }
    return size;
}

/* Wrap |content| in a DER TLV. A NULL content means an earlier step failed. */
static uint8_t *OcspWrapTlv(uint8_t tag, const uint8_t *content, uint32_t contentLen, uint32_t *outLen)
{
    if (content == NULL || outLen == NULL) {
        return NULL;
    }
    uint32_t hdrLen = 1 + OcspDerLenSize(contentLen);
    if (contentLen > UINT32_MAX - hdrLen) {
        return NULL;
    }
    uint8_t *out = BSL_SAL_Malloc(hdrLen + contentLen);
    if (out == NULL) {
        return NULL;
    }
    out[0] = tag;
    (void)OcspEncodeDerLen(contentLen, out + 1);
    if (contentLen != 0) {
        memcpy(out + hdrLen, content, contentLen);
    }
    *outLen = hdrLen + contentLen;
    return out;
}

/* Concatenate |count| byte ranges into one buffer. */
static uint8_t *OcspConcat(const uint8_t *const *parts, const uint32_t *lens, uint32_t count, uint32_t *outLen)
{
    uint32_t total = 0;
    for (uint32_t i = 0; i < count; i++) {
        total += lens[i];
    }
    uint8_t *out = BSL_SAL_Malloc(total == 0 ? 1 : total);
    if (out == NULL) {
        return NULL;
    }
    uint32_t pos = 0;
    for (uint32_t i = 0; i < count; i++) {
        if (lens[i] != 0) {
            memcpy(out + pos, parts[i], lens[i]);
            pos += lens[i];
        }
    }
    *outLen = pos;
    return out;
}

/* Extensions SEQUENCE with |extCount| unknown non-critical extensions. */
static uint8_t *OcspBuildExtSeq(uint32_t extCount, uint32_t *outLen)
{
    if (extCount == 0 || extCount > UINT32_MAX / 8) { /* 8: encoded size of one extension. */
        return NULL;
    }
    uint32_t contentLen = extCount * 8;
    uint8_t *content = BSL_SAL_Malloc(contentLen);
    if (content == NULL) {
        return NULL;
    }
    for (uint32_t i = 0; i < extCount; i++) {
        uint8_t *p = content + i * 8;
        p[0] = 0x30;
        p[1] = 0x06;
        p[2] = 0x06;
        p[3] = 0x02;
        p[4] = 0x2A;
        p[5] = (uint8_t)(i + 1);
        p[6] = 0x04;
        p[7] = 0x00;
    }
    uint8_t *out = OcspWrapTlv(0x30, content, contentLen, outLen);
    BSL_SAL_Free(content);
    return out;
}

/* RDNSequence with |fullRdnCount| 11-byte RDNs plus one RDN whose value is
 * |tailValLen| 'a' bytes, so a test can land on an exact Name length. */
static uint8_t *OcspBuildNameDerEx(uint32_t fullRdnCount, uint32_t tailValLen, uint32_t *outLen)
{
    if (tailValLen == 0 || tailValLen > 126) { /* 126: largest value a one-octet length holds here. */
        return NULL;
    }
    uint32_t tailLen = 10 + tailValLen;
    if (fullRdnCount > (UINT32_MAX - tailLen) / sizeof(g_ocspTestRdnDer)) {
        return NULL;
    }
    uint32_t contentLen = fullRdnCount * sizeof(g_ocspTestRdnDer) + tailLen;
    uint8_t *content = BSL_SAL_Malloc(contentLen);
    if (content == NULL) {
        return NULL;
    }
    for (uint32_t i = 0; i < fullRdnCount; i++) {
        memcpy(content + i * sizeof(g_ocspTestRdnDer), g_ocspTestRdnDer, sizeof(g_ocspTestRdnDer));
    }
    uint8_t *tail = content + fullRdnCount * sizeof(g_ocspTestRdnDer);
    tail[0] = 0x31;
    tail[1] = (uint8_t)(8 + tailValLen);
    tail[2] = 0x30;
    tail[3] = (uint8_t)(6 + tailValLen);
    tail[4] = 0x06;
    tail[5] = 0x02;
    tail[6] = 0x2A;
    tail[7] = 0x03;
    tail[8] = 0x0C;
    tail[9] = (uint8_t)tailValLen;
    memset(tail + 10, 'a', tailValLen);
    uint8_t *out = OcspWrapTlv(0x30, content, contentLen, outLen);
    BSL_SAL_Free(content);
    return out;
}

/* requestList SEQUENCE OF Request with |reqCount| entries. */
static uint8_t *OcspBuildReqListDer(uint32_t reqCount, uint32_t *outLen)
{
    if (reqCount == 0 || reqCount > UINT32_MAX / sizeof(g_ocspTestSingleReqDer)) {
        return NULL;
    }
    uint32_t contentLen = reqCount * sizeof(g_ocspTestSingleReqDer);
    uint8_t *content = BSL_SAL_Malloc(contentLen);
    if (content == NULL) {
        return NULL;
    }
    for (uint32_t i = 0; i < reqCount; i++) {
        memcpy(content + i * sizeof(g_ocspTestSingleReqDer), g_ocspTestSingleReqDer,
               sizeof(g_ocspTestSingleReqDer));
    }
    uint8_t *out = OcspWrapTlv(0x30, content, contentLen, outLen);
    BSL_SAL_Free(content);
    return out;
}

/* Unsigned OCSPRequest carrying |name| (ownership taken) as requestorName. */
static uint8_t *OcspBuildReqDerWithNameTlv(uint8_t *name, uint32_t nameLen, uint32_t *outLen)
{
    uint32_t gnLen = 0;
    uint32_t rnLen = 0;
    uint32_t listLen = 0;
    uint32_t tbsContentLen = 0;
    uint32_t tbsLen = 0;

    if (name == NULL) {
        return NULL;
    }
    uint8_t *gn = OcspWrapTlv(0xA4, name, nameLen, &gnLen);
    BSL_SAL_Free(name);
    if (gn == NULL) {
        return NULL;
    }
    uint8_t *requestorName = OcspWrapTlv(0xA1, gn, gnLen, &rnLen);
    BSL_SAL_Free(gn);
    if (requestorName == NULL) {
        return NULL;
    }
    uint8_t *list = OcspBuildReqListDer(1, &listLen);
    if (list == NULL) {
        BSL_SAL_Free(requestorName);
        return NULL;
    }
    const uint8_t *parts[2] = {requestorName, list};
    uint32_t lens[2] = {rnLen, listLen};
    uint8_t *tbsContent = OcspConcat(parts, lens, 2, &tbsContentLen);
    BSL_SAL_Free(requestorName);
    BSL_SAL_Free(list);
    if (tbsContent == NULL) {
        return NULL;
    }
    uint8_t *tbs = OcspWrapTlv(0x30, tbsContent, tbsContentLen, &tbsLen);
    BSL_SAL_Free(tbsContent);
    if (tbs == NULL) {
        return NULL;
    }
    uint8_t *out = OcspWrapTlv(0x30, tbs, tbsLen, outLen);
    BSL_SAL_Free(tbs);
    return out;
}

static uint8_t *OcspBuildReqDerWithNameTail(uint32_t fullRdnCount, uint32_t tailValLen, uint32_t *outLen)
{
    uint32_t nameLen = 0;
    uint8_t *name = OcspBuildNameDerEx(fullRdnCount, tailValLen, &nameLen);
    return OcspBuildReqDerWithNameTlv(name, nameLen, outLen);
}

/* Unsigned OCSPRequest whose single Request carries |extCount| extensions [0]. */
static uint8_t *OcspBuildReqDerWithSingleExt(uint32_t extCount, uint32_t *outLen)
{
    if (extCount == 0) {
        return NULL;
    }
    uint32_t extLen = 0;
    uint32_t extExplicitLen = 0;
    uint32_t contentLen = 0;
    uint32_t singleLen = 0;
    uint32_t listLen = 0;
    uint32_t tbsLen = 0;
    uint8_t *extSeq = OcspBuildExtSeq(extCount, &extLen);
    if (extSeq == NULL) {
        return NULL;
    }
    uint8_t *extExplicit = OcspWrapTlv(0xA0, extSeq, extLen, &extExplicitLen);
    BSL_SAL_Free(extSeq);
    if (extExplicit == NULL) {
        return NULL;
    }
    /* Reuse the reqCert content of the fixed Request (skip its 2-byte header). */
    const uint8_t *parts[2] = {g_ocspTestSingleReqDer + 2, extExplicit};
    uint32_t lens[2] = {sizeof(g_ocspTestSingleReqDer) - 2, extExplicitLen};
    uint8_t *content = OcspConcat(parts, lens, 2, &contentLen);
    BSL_SAL_Free(extExplicit);
    if (content == NULL) {
        return NULL;
    }
    uint8_t *single = OcspWrapTlv(0x30, content, contentLen, &singleLen);
    BSL_SAL_Free(content);
    if (single == NULL) {
        return NULL;
    }
    uint8_t *list = OcspWrapTlv(0x30, single, singleLen, &listLen);
    BSL_SAL_Free(single);
    if (list == NULL) {
        return NULL;
    }
    uint8_t *tbs = OcspWrapTlv(0x30, list, listLen, &tbsLen);
    BSL_SAL_Free(list);
    if (tbs == NULL) {
        return NULL;
    }
    uint8_t *out = OcspWrapTlv(0x30, tbs, tbsLen, outLen);
    BSL_SAL_Free(tbs);
    return out;
}

/* Self-signed certificate whose Subject DN exceeds HITLS_OCSP_MAX_NAME_DER_LEN. */
static bool NewLongDnCert(HITLS_X509_Cert **cert, CRYPT_EAL_PkeyCtx *key, uint32_t valueLen)
{
    HITLS_X509_Cert *c = HITLS_X509_CertNew();
    BslList *dn = NULL;
    uint8_t *value = NULL;
    BSL_Buffer der = {0};
    int32_t version = HITLS_X509_VERSION_3;
    uint8_t serial[4] = {0x11, 0x22, 0x33, 0x44};
    BSL_TIME before = {0};
    BSL_TIME after = {0};
    bool success = false;

    ASSERT_TRUE(c != NULL);
    ASSERT_EQ(BSL_SAL_SysTimeGet(&before), BSL_SUCCESS);
    after = before;
    after.year += 10;
    serial[0] |= 0x80; /* keep the synthetic serial positive. */
    ASSERT_EQ(HITLS_X509_CertCtrl(c, HITLS_X509_SET_VERSION, &version, sizeof(version)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(c, HITLS_X509_SET_BEFORE_TIME, &before, sizeof(BSL_TIME)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(c, HITLS_X509_SET_AFTER_TIME, &after, sizeof(BSL_TIME)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(c, HITLS_X509_SET_SERIALNUM, serial, sizeof(serial)), HITLS_PKI_SUCCESS);
    value = BSL_SAL_Malloc(valueLen);
    ASSERT_TRUE(value != NULL);
    memset(value, 'a', valueLen);
    dn = HITLS_X509_DnListNew();
    ASSERT_TRUE(dn != NULL);
    HITLS_X509_DN name = {BSL_CID_AT_GIVENNAME, value, valueLen};
    ASSERT_EQ(HITLS_X509_AddDnName(dn, &name, 1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(c, HITLS_X509_SET_SUBJECT_DN, dn, sizeof(BslList)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(c, HITLS_X509_SET_ISSUER_DN, dn, sizeof(BslList)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(c, HITLS_X509_SET_PUBKEY, key, sizeof(void *)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertSign(CRYPT_MD_SHA256, key, NULL, c), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, c, &der), HITLS_PKI_SUCCESS);
    *cert = c;
    success = true;
EXIT:
    BSL_SAL_Free(der.data);
    BSL_SAL_Free(value);
    HITLS_X509_DnListFree(dn);
    if (!success) {
        HITLS_X509_CertFree(c);
    }
    return success;
}

/* Unsigned request with one SingleReq for |cert| issued by |issuer|. */
static bool NewRequest(HITLS_X509_Cert *cert, HITLS_X509_Cert *issuer, HITLS_OCSP_Req **req)
{
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_OCSP_CertId *id = NULL;
    HITLS_OCSP_SingleReq *single = NULL;
    bool success = false;

    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(md != NULL);
    id = HITLS_OCSP_CertIdNewFromCert(md, cert, issuer);
    ASSERT_TRUE(id != NULL);
    single = HITLS_OCSP_SingleReqNew(id);
    ASSERT_TRUE(single != NULL);
    id = NULL;
    *req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(*req != NULL);
    ASSERT_EQ(HITLS_OCSP_ReqCtrl(*req, HITLS_OCSP_REQ_ADD_SINGLEREQ, single, sizeof(single)), HITLS_PKI_SUCCESS);
    single = NULL;
    success = true;
EXIT:
    HITLS_OCSP_SingleReqFree(single);
    HITLS_OCSP_CertIdFree(id);
    CRYPT_EAL_MdFreeCtx(md);
    if (!success) {
        HITLS_OCSP_ReqFree(*req);
        *req = NULL;
    }
    return success;
}

/**
 * @test  SDV_PKI_OCSP_REQ_NAME_LIMIT_TC001
 * @brief Reject a requestorName one byte over the DER length limit.
 * @expect The value at the limit parses; one byte more returns NAME_LEN_EXCEEDED.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_NAME_LIMIT_TC001(void)
{
    HITLS_OCSP_Req *req = NULL;
    BSL_Buffer der = {0};

    TestMemInit();

    /* 370 uniform 11-byte RDNs plus one 18-byte RDN make the directoryName
     * GeneralName TLV exactly HITLS_OCSP_MAX_NAME_DER_LEN bytes. */
    der.data = OcspBuildReqDerWithNameTail(370, 8, &der.dataLen);
    ASSERT_TRUE(der.data != NULL);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &der, &req), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(req != NULL);
    HITLS_OCSP_ReqFree(req);
    req = NULL;
    BSL_SAL_Free(der.data);
    der.data = NULL;

    der.data = OcspBuildReqDerWithNameTail(370, 9, &der.dataLen);
    ASSERT_TRUE(der.data != NULL);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &der, &req), HITLS_OCSP_ERR_NAME_LEN_EXCEEDED);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_OCSP_ERR_NAME_LEN_EXCEEDED);
    ASSERT_TRUE(req == NULL);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_SAL_Free(der.data);
}
/* END_CASE */

/**
 * @test  SDV_PKI_OCSP_REQ_SINGLEEXT_LIMIT_TC001
 * @brief Check the singleRequestExtensions count while parsing.
 * @expect The at-limit request parses; one extension more returns
 *         HITLS_X509_ERR_EXT_COUNT_EXCEEDED.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SINGLEEXT_LIMIT_TC001(void)
{
    HITLS_OCSP_Req *req = NULL;
    BSL_Buffer der = {0};

    TestMemInit();

    der.data = OcspBuildReqDerWithSingleExt(HITLS_OCSP_MAX_EXT_COUNT, &der.dataLen);
    ASSERT_TRUE(der.data != NULL);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &der, &req), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(req != NULL);
    HITLS_OCSP_ReqFree(req);
    req = NULL;
    BSL_SAL_Free(der.data);
    der.data = NULL;

    der.data = OcspBuildReqDerWithSingleExt(HITLS_OCSP_MAX_EXT_COUNT + 1, &der.dataLen);
    ASSERT_TRUE(der.data != NULL);
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &der, &req), HITLS_X509_ERR_EXT_COUNT_EXCEEDED);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_X509_ERR_EXT_COUNT_EXCEEDED);
    ASSERT_TRUE(req == NULL);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_SAL_Free(der.data);
}
/* END_CASE */

/**
 * @test  SDV_PKI_OCSP_REQ_SIGN_NAME_LIMIT_TC001
 * @brief Reject an over-long requestorName when signing a request.
 * @expect Signing fails with NAME_LEN_EXCEEDED, mirroring the parse limit.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SIGN_NAME_LIMIT_TC001(void)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_X509_Cert *ee = NULL;
    HITLS_X509_Cert *ica = NULL;
    HITLS_X509_Cert *signer = NULL;
    CRYPT_EAL_PkeyCtx *key = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_A, &ee), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_CA, &ica), 0);
    ASSERT_TRUE(NewRequest(ee, ica, &req));
    ASSERT_TRUE(NewKey(CRYPT_PKEY_RSA, 0, 0, &key));
    /* 4200 bytes of givenName plus the RDN/Name headers exceed the 4096-byte limit. */
    ASSERT_TRUE(NewLongDnCert(&signer, key, 4200));

    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, signer, NULL, req, 0),
              HITLS_OCSP_ERR_NAME_LEN_EXCEEDED);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_OCSP_ERR_NAME_LEN_EXCEEDED);

EXIT:
    HITLS_OCSP_ReqFree(req);
    HITLS_X509_CertFree(ee);
    HITLS_X509_CertFree(ica);
    HITLS_X509_CertFree(signer);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test  SDV_PKI_OCSP_REQ_SIGN_CERTS_LIMIT_TC001
 * @brief Reject a certs list over the limit when signing a request.
 * @expect The signer certificate plus MAX_CERTS - 1 extras is accepted; one more
 *         returns CERT_COUNT_EXCEEDED, mirroring the parse limit. The rejected
 *         request is left unchanged and can still be encoded as unsigned.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_SIGN_CERTS_LIMIT_TC001(void)
{
    HITLS_OCSP_Req *reqAtLimit = NULL;
    HITLS_OCSP_Req *reqOverLimit = NULL;
    HITLS_X509_Cert *ee = NULL;
    HITLS_X509_Cert *ica = NULL;
    HITLS_X509_Cert *signer = NULL;
    HITLS_X509_Cert *extra[HITLS_OCSP_MAX_CERTS] = {0};
    HITLS_X509_List *certs = NULL;
    CRYPT_EAL_PkeyCtx *key = NULL;
    BSL_Buffer der = {0};

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_A, &ee), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_CA, &ica), 0);
    ASSERT_TRUE(NewKey(CRYPT_PKEY_RSA, 0, 0, &key));
    ASSERT_TRUE(NewSigner(key, key, CRYPT_MD_SHA256, &signer));

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    for (uint32_t i = 0; i < HITLS_OCSP_MAX_CERTS; i++) {
        ASSERT_TRUE(NewSigner(key, key, CRYPT_MD_SHA256, &extra[i]));
    }
    /* The signer certificate is embedded automatically, so MAX_CERTS - 1 extra
     * certificates fill the certs SEQUENCE exactly. */
    for (uint32_t i = 0; i < HITLS_OCSP_MAX_CERTS - 1; i++) {
        ASSERT_EQ(BSL_LIST_AddElement(certs, extra[i], BSL_LIST_POS_END), BSL_SUCCESS);
    }
    ASSERT_TRUE(NewRequest(ee, ica, &reqAtLimit));
    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, signer, certs, reqAtLimit, 0), HITLS_PKI_SUCCESS);

    ASSERT_EQ(BSL_LIST_AddElement(certs, extra[HITLS_OCSP_MAX_CERTS - 1], BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_TRUE(NewRequest(ee, ica, &reqOverLimit));
    ASSERT_EQ(HITLS_OCSP_ReqSign(CRYPT_MD_SHA256, key, NULL, signer, certs, reqOverLimit, 0),
              HITLS_OCSP_ERR_CERT_COUNT_EXCEEDED);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_OCSP_ERR_CERT_COUNT_EXCEEDED);
    /* The failed sign must leave the request unchanged, so it can still be
     * encoded as an unsigned request. */
    ASSERT_EQ(HITLS_OCSP_ReqGenBuff(BSL_FORMAT_ASN1, reqOverLimit, &der), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(der.data != NULL);

EXIT:
    BSL_SAL_Free(der.data);
    HITLS_OCSP_ReqFree(reqAtLimit);
    HITLS_OCSP_ReqFree(reqOverLimit);
    HITLS_X509_CertFree(ee);
    HITLS_X509_CertFree(ica);
    HITLS_X509_CertFree(signer);
    for (uint32_t i = 0; i < HITLS_OCSP_MAX_CERTS; i++) {
        HITLS_X509_CertFree(extra[i]);
    }
    BSL_LIST_FREE(certs, KeepCert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */
