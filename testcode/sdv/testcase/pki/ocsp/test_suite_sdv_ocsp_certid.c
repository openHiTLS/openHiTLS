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

/* BEGIN_HEADER */
#include "hitls_build.h"
#include "bsl_err.h"
#include "bsl_errno.h"
#include "bsl_sal.h"
#include "bsl_list.h"
#include "crypt_eal_md.h"
#include "crypt_algid.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_ocsp.h"
#include "hitls_pki_errno.h"
#include "stub_utils.h"
#include "test.h"
#include "crypto_test_util.h"

#define CERTID_CA_A "../testdata/cert/ocsp/c01-h0-rootca.cert.pem"
#define CERTID_EE_A "../testdata/cert/ocsp/c01-h1-leaf-by-h0.cert.pem"
#define CERTID_EE_B "../testdata/cert/ocsp/c01b-h1-leaf-by-h0.cert.pem"
#define CERTID_CA_SAME_NAME "../testdata/cert/ocsp/c02-h0-rootca.cert.pem"
#define CERTID_EE_SAME_NAME "../testdata/cert/ocsp/c02-h1-leaf-by-h0.cert.pem"
#define CERTID_CA_SAME_KEY "../testdata/cert/ocsp/c03-h0-rootca.cert.pem"
#define CERTID_EE_SAME_KEY "../testdata/cert/ocsp/c03-h1-leaf-by-h0.cert.pem"

STUB_DEFINE_RET3(int32_t, CRYPT_EAL_MdUpdate, CRYPT_EAL_MdCtx *, const uint8_t *, uint32_t);

static int32_t FailUpdate(CRYPT_EAL_MdCtx *ctx, const uint8_t *data, uint32_t len)
{
    (void)ctx;
    (void)data;
    (void)len;
    return BSL_MALLOC_FAIL;
}

static bool CheckInfo(HITLS_OCSP_CertId *id, int alg, const uint8_t *name, uint32_t nameLen,
    const uint8_t *key, uint32_t keyLen, const uint8_t *serial, uint32_t serialLen)
{
    CRYPT_MD_AlgId actual = 0;
    BSL_Buffer n = {0}, k = {0}, s = {0};
    if (HITLS_OCSP_CertIdGetInfo(id, &actual, &n, &k, &s) != HITLS_PKI_SUCCESS) {
        return false;
    }
    return actual == (CRYPT_MD_AlgId)alg && n.dataLen == nameLen && k.dataLen == keyLen &&
        s.dataLen == serialLen && memcmp(n.data, name, nameLen) == 0 &&
        memcmp(k.data, key, keyLen) == 0 && memcmp(s.data, serial, serialLen) == 0;
}
/* END_HEADER */

/**
 * @test SDV_PKI_OCSP_CERT_ID_CREATE_TC001
 * @brief Hash independently extracted Subject DER and BIT STRING bytes.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CERT_ID_CREATE_TC001(int alg, Hex *subject, Hex *pubkey)
{
    HITLS_X509_Cert *ca = NULL, *ee = NULL;
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_OCSP_CertId *id = NULL;
    uint8_t name[32], key[32], one = 1; /* 32 bytes: SHA-256 digest capacity; 1: expected certificate serial. */
    uint32_t nlen = sizeof(name), klen = sizeof(key);

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERTID_CA_A, &ca), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERTID_EE_A, &ee), HITLS_PKI_SUCCESS);

    /* Compute name and public-key hashes independently as expected CertID fields. */
    ASSERT_EQ(CRYPT_EAL_Md(alg, subject->x, subject->len, name, &nlen), 0);
    ASSERT_EQ(CRYPT_EAL_Md(alg, pubkey->x, pubkey->len, key, &klen), 0);

    md = CRYPT_EAL_MdNewCtx(alg);
    ASSERT_TRUE(md != NULL);

    id = HITLS_OCSP_CertIdNewFromCert(md, ee, ca);
    ASSERT_TRUE(id != NULL);

    ASSERT_TRUE(CheckInfo(id, alg, name, nlen, key, klen, &one, sizeof(one)));

EXIT:
    HITLS_OCSP_CertIdFree(id);
    CRYPT_EAL_MdFreeCtx(md);
    HITLS_X509_CertFree(ee);
    HITLS_X509_CertFree(ca);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CERT_ID_CREATE_TC002
 * @brief Reject each unsupported digest algorithm.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CERT_ID_CREATE_TC002(int alg)
{
    HITLS_X509_Cert *ca = NULL, *ee = NULL;
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_OCSP_CertId *id = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERTID_CA_A, &ca), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERTID_EE_A, &ee), HITLS_PKI_SUCCESS);

    md = CRYPT_EAL_MdNewCtx(alg);
    ASSERT_TRUE(md != NULL);

    /* Reject unsupported digest algorithms with the specified error. */
    id = HITLS_OCSP_CertIdNewFromCert(md, ee, ca);
    ASSERT_TRUE(id == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_MD_UNSUPPORT);

EXIT:
    HITLS_OCSP_CertIdFree(id);
    CRYPT_EAL_MdFreeCtx(md);
    HITLS_X509_CertFree(ee);
    HITLS_X509_CertFree(ca);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CERT_ID_CREATE_TC003
 * @brief Reuse one caller-owned digest context for serials 1 and 2.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CERT_ID_CREATE_TC003(void)
{
    HITLS_X509_Cert *ca = NULL, *ee = NULL;
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_OCSP_CertId *id = NULL;
    HITLS_X509_Cert *ee2 = NULL;
    HITLS_OCSP_CertId *id2 = NULL;
    BSL_Buffer s = {0};

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERTID_CA_A, &ca), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERTID_EE_A, &ee), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERTID_EE_B, &ee2), 0);

    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(md != NULL);

    /* Reuse the digest context for two CertIDs and check their serial numbers. */
    id = HITLS_OCSP_CertIdNewFromCert(md, ee, ca);
    ASSERT_TRUE(id != NULL);

    id2 = HITLS_OCSP_CertIdNewFromCert(md, ee2, ca);
    ASSERT_TRUE(id2 != NULL);

    ASSERT_EQ(HITLS_OCSP_CertIdGetInfo(id, NULL, NULL, NULL, &s), 0);
    ASSERT_EQ(s.dataLen, 1);
    ASSERT_EQ(s.data[0], 1);

    ASSERT_EQ(HITLS_OCSP_CertIdGetInfo(id2, NULL, NULL, NULL, &s), 0);
    ASSERT_EQ(s.dataLen, 1);
    ASSERT_EQ(s.data[0], 2); /* 2: expected certificate serial number. */
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

EXIT:
    HITLS_OCSP_CertIdFree(id2);
    HITLS_X509_CertFree(ee2);
    HITLS_OCSP_CertIdFree(id);
    CRYPT_EAL_MdFreeCtx(md);
    HITLS_X509_CertFree(ee);
    HITLS_X509_CertFree(ca);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CERT_ID_CREATE_TC004
 * @brief Reject each NULL constructor argument.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CERT_ID_CREATE_TC004(void)
{
    HITLS_X509_Cert *ca = NULL, *ee = NULL;
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_OCSP_CertId *id = NULL;

    TestMemInit();

    ca = HITLS_X509_CertNew();
    ee = HITLS_X509_CertNew();
    ASSERT_TRUE(ca != NULL && ee != NULL);

    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(md != NULL);

    /* Pass each NULL argument separately and check the exact creation error. */
    id = HITLS_OCSP_CertIdNewFromCert(NULL, ee, ca);
    ASSERT_TRUE(id == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_NULL_POINTER);
    BSL_ERR_ClearError();

    id = HITLS_OCSP_CertIdNewFromCert(md, NULL, ca);
    ASSERT_TRUE(id == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_NULL_POINTER);
    BSL_ERR_ClearError();

    id = HITLS_OCSP_CertIdNewFromCert(md, ee, NULL);
    ASSERT_TRUE(id == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    HITLS_OCSP_CertIdFree(id);
    CRYPT_EAL_MdFreeCtx(md);
    HITLS_X509_CertFree(ee);
    HITLS_X509_CertFree(ca);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CERT_ID_CREATE_TC005
 * @brief Propagate MdUpdate failure, then retry the same inputs.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CERT_ID_CREATE_TC005(void)
{
    HITLS_X509_Cert *ca = NULL, *ee = NULL;
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_OCSP_CertId *id = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERTID_CA_A, &ca), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERTID_EE_A, &ee), HITLS_PKI_SUCCESS);

    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(md != NULL);

    /* Inject digest update failure, restore the interface, and retry successfully. */
    STUB_REPLACE(CRYPT_EAL_MdUpdate, FailUpdate);

    id = HITLS_OCSP_CertIdNewFromCert(md, ee, ca);
    ASSERT_TRUE(id == NULL);

    STUB_RESTORE(CRYPT_EAL_MdUpdate);
    BSL_ERR_ClearError();

    id = HITLS_OCSP_CertIdNewFromCert(md, ee, ca);
    ASSERT_TRUE(id != NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

EXIT:
    STUB_RESTORE(CRYPT_EAL_MdUpdate);
    HITLS_OCSP_CertIdFree(id);
    CRYPT_EAL_MdFreeCtx(md);
    HITLS_X509_CertFree(ee);
    HITLS_X509_CertFree(ca);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CERT_ID_PARSE_TC001
 * @brief Read every CertID field through both public parsing paths.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CERT_ID_PARSE_TC001(Hex *reqDer, Hex *respDer, int alg, Hex *name, Hex *key, int serial)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_SingleReq *sr = NULL;
    HITLS_OCSP_SingleResp *ss = NULL;
    HITLS_OCSP_CertId *id = NULL;
    CRYPT_MD_AlgId actual = 0;
    BSL_Buffer n = {0}, k = {0}, s = {0};
    uint32_t value = 0, i;
    int entry;

    TestMemInit();

    /* Extract CertIDs from both request and response and check every field. */
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)reqDer, &req), 0);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)respDer, &resp), 0);
    ASSERT_TRUE(req != NULL && resp != NULL);

    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(req, 0, &sr), 0);
    ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(sr, &id), 0);

    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(basic, 0, &ss), 0);

    for (entry = 0; entry < 2; entry++) { /* 2: inspect both request and response CertID paths. */
        if (entry == 1) {
            ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(ss, HITLS_OCSP_SINGLERESP_GET_CERTID, &id, sizeof(id)), 0);
        }

        ASSERT_EQ(HITLS_OCSP_CertIdGetInfo(id, &actual, &n, &k, &s), 0);
        ASSERT_EQ(actual, alg);
        ASSERT_COMPARE("name hash", n.data, n.dataLen, name->x, name->len);
        ASSERT_COMPARE("key hash", k.data, k.dataLen, key->x, key->len);

        /* 2 bytes: maximum serial encoding length used by these vectors. */
        ASSERT_TRUE(s.data != NULL && s.dataLen > 0 && s.dataLen <= 2);

        value = 0;
        for (i = 0; i < s.dataLen; i++) {
            value = (value << 8) | s.data[i]; /* 8: shift by one octet when decoding a big-endian integer. */
        }
        ASSERT_EQ(value, serial);
    }

    ASSERT_EQ(BSL_ERR_GetLastError(), 0);

EXIT:
    HITLS_OCSP_ReqFree(req);
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CERT_ID_PARSE_TC002
 * @brief Reject malformed CertID in requests and responses, leaving outputs NULL.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CERT_ID_PARSE_TC002(Hex *reqDer, Hex *respDer)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_OCSP_Resp *resp = NULL;

    TestMemInit();

    /* Both parsers must reject invalid hash lengths and leave outputs NULL. */
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)reqDer, &req), HITLS_OCSP_ERR_INVALID_HASH_LEN);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)respDer, &resp), HITLS_OCSP_ERR_INVALID_HASH_LEN);
    ASSERT_TRUE(req == NULL && resp == NULL);

EXIT:
    HITLS_OCSP_ReqFree(req);
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CERT_ID_PARSE_TC003
 * @brief Reject malformed CertID in requests and responses, leaving outputs NULL.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CERT_ID_PARSE_TC003(Hex *reqDer, Hex *respDer)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_OCSP_Resp *resp = NULL;

    TestMemInit();

    /* Both parsers must reject malformed serial-number integers. */
    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)reqDer, &req), BSL_ASN1_ERR_DECODE_INT);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)respDer, &resp), BSL_ASN1_ERR_DECODE_INT);
    ASSERT_TRUE(req == NULL && resp == NULL);

EXIT:
    HITLS_OCSP_ReqFree(req);
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CERT_ID_CMP_TC001
 * @brief Compare two parsed CertIDs against the expected return value.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CERT_ID_CMP_TC001(Hex *baseDer, Hex *compareDer, int expectedRet)
{
    HITLS_OCSP_Req *base = NULL, *candidate = NULL;
    HITLS_OCSP_SingleReq *single = NULL;
    HITLS_OCSP_CertId *id = NULL, *other = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)baseDer, &base), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(base, 0, &single), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(single, &id), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)compareDer, &candidate), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(candidate, 0, &single), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(single, &other), HITLS_PKI_SUCCESS);

    /* Compare the parsed CertIDs against the expected result for this vector. */
    ASSERT_EQ(HITLS_OCSP_CertIdCmp(id, other), expectedRet);

EXIT:
    HITLS_OCSP_ReqFree(candidate);
    HITLS_OCSP_ReqFree(base);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CERT_ID_CMP_TC002
 * @brief Return unequal when either comparison operand is NULL.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CERT_ID_CMP_TC002(void)
{
    HITLS_OCSP_CertId *placeholder = NULL;
    HITLS_OCSP_CertId *id = (HITLS_OCSP_CertId *)&placeholder;

    TestMemInit();

    /* NULL checks return before the non-NULL placeholder is accessed. */
    ASSERT_EQ(HITLS_OCSP_CertIdCmp(NULL, id), 1);
    ASSERT_EQ(HITLS_OCSP_CertIdCmp(id, NULL), 1);
    ASSERT_EQ(HITLS_OCSP_CertIdCmp(NULL, NULL), 1);

EXIT:
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CERT_ID_GET_TC001
 * @brief Omit one output while checking other values and borrowed buffer addresses.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CERT_ID_GET_TC001(Hex *reqDer, int expectedAlg, Hex *expectedName,
    Hex *expectedKey, Hex *expectedSerial)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_OCSP_SingleReq *single = NULL;
    HITLS_OCSP_CertId *id = NULL;
    CRYPT_MD_AlgId alg = 0;
    BSL_Buffer nameHash = {0}, keyHash = {0}, serial = {0};

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)reqDer, &req), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(req, 0, &single), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(single, &id), HITLS_PKI_SUCCESS);

    /* Omit each optional output and check the remaining fields and borrowed buffers. */
    ASSERT_EQ(HITLS_OCSP_CertIdGetInfo(id, NULL, &nameHash, &keyHash, &serial), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("name hash", nameHash.data, nameHash.dataLen, expectedName->x, expectedName->len);
    ASSERT_COMPARE("key hash", keyHash.data, keyHash.dataLen, expectedKey->x, expectedKey->len);
    ASSERT_COMPARE("serial", serial.data, serial.dataLen, expectedSerial->x, expectedSerial->len);

    keyHash = (BSL_Buffer){0};
    serial = (BSL_Buffer){0};
    ASSERT_EQ(HITLS_OCSP_CertIdGetInfo(id, &alg, NULL, &keyHash, &serial), HITLS_PKI_SUCCESS);
    ASSERT_EQ(alg, expectedAlg);
    ASSERT_COMPARE("key hash", keyHash.data, keyHash.dataLen, expectedKey->x, expectedKey->len);
    ASSERT_COMPARE("serial", serial.data, serial.dataLen, expectedSerial->x, expectedSerial->len);

    alg = 0;
    nameHash = (BSL_Buffer){0};
    serial = (BSL_Buffer){0};
    ASSERT_EQ(HITLS_OCSP_CertIdGetInfo(id, &alg, &nameHash, NULL, &serial), HITLS_PKI_SUCCESS);
    ASSERT_EQ(alg, expectedAlg);
    ASSERT_COMPARE("name hash", nameHash.data, nameHash.dataLen, expectedName->x, expectedName->len);
    ASSERT_COMPARE("serial", serial.data, serial.dataLen, expectedSerial->x, expectedSerial->len);

    alg = 0;
    nameHash = (BSL_Buffer){0};
    keyHash = (BSL_Buffer){0};
    ASSERT_EQ(HITLS_OCSP_CertIdGetInfo(id, &alg, &nameHash, &keyHash, NULL), HITLS_PKI_SUCCESS);
    ASSERT_EQ(alg, expectedAlg);
    ASSERT_COMPARE("name hash", nameHash.data, nameHash.dataLen, expectedName->x, expectedName->len);
    ASSERT_COMPARE("key hash", keyHash.data, keyHash.dataLen, expectedKey->x, expectedKey->len);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_SINGLE_REQ_GET_TC001
 * @brief Reject each NULL required argument before field access.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SINGLE_REQ_GET_TC001(void)
{
    HITLS_OCSP_SingleReq *placeholder = NULL;
    HITLS_OCSP_CertId *id = NULL;

    TestMemInit();

    /* A NULL output is rejected before the non-NULL placeholder is accessed. */
    ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId(NULL, &id), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_SingleReqGetCertId((HITLS_OCSP_SingleReq *)&placeholder, NULL),
        HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_COUNT_TC001
 * @brief Reject each NULL required argument before field access.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_COUNT_TC001(void)
{
    HITLS_OCSP_Req *req = NULL;
    uint32_t count = 0;

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);

    /* Count queries require both an object and an output address. */
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(NULL, &count), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqCount(req, NULL), HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_REQ_GET_ITEM_TC001
 * @brief Reject each NULL required argument before field access.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_REQ_GET_ITEM_TC001(void)
{
    HITLS_OCSP_Req *req = NULL;
    HITLS_OCSP_SingleReq *single = NULL;

    TestMemInit();

    req = HITLS_OCSP_ReqNew();
    ASSERT_TRUE(req != NULL);

    /* Entry queries require both a request and an output address. */
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(NULL, 0, &single), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_ReqGetSingleReqByIndex(req, 0, NULL), HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_COUNT_TC001
 * @brief Reject each NULL required argument before field access.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_COUNT_TC001(void)
{
    HITLS_OCSP_BasicResp *basic = NULL;
    uint32_t count = 0;

    TestMemInit();

    basic = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(basic != NULL);

    /* Count queries require both a response and an output address. */
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespCount(NULL, &count), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespCount(basic, NULL), HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_GET_ITEM_TC001
 * @brief Reject each NULL required argument before field access.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_GET_ITEM_TC001(void)
{
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_SingleResp *single = NULL;

    TestMemInit();

    basic = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(basic != NULL);

    /* Entry queries require both a response and an output address. */
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(NULL, 0, &single), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(basic, 0, NULL), HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_FIND_TC001
 * @brief Reject each NULL required argument before field access.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_FIND_TC001(void)
{
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_CertId *placeholder = NULL;
    HITLS_OCSP_CertId *id = (HITLS_OCSP_CertId *)&placeholder;
    HITLS_OCSP_SingleResp *found = NULL;

    TestMemInit();

    basic = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(basic != NULL);

    /* Required arguments are checked before the CertID placeholder is accessed. */
    ASSERT_EQ(HITLS_OCSP_BasicRespFindResp(NULL, id, &found), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_BasicRespFindResp(basic, NULL, &found), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_BasicRespFindResp(basic, id, NULL), HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_SIGNER_GET_TC001
 * @brief Reject a NULL response or signer output.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SIGNER_GET_TC001(void)
{
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *signer = NULL;

    TestMemInit();

    basic = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(basic != NULL);

    /* The optional certificate list may be NULL; required arguments are checked first. */
    ASSERT_EQ(HITLS_OCSP_BasicRespGetSigner(NULL, NULL, &signer), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetSigner(basic, NULL, NULL), HITLS_OCSP_ERR_NULL_POINTER);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_CERT_ID_CMP_TC003
 * @brief Distinguish same-name/different-key and different-name/same-key issuers.
 * @expect Match the reviewed design assertions.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_CERT_ID_CMP_TC003(int alg, int group)
{
    HITLS_X509_Cert *ca = NULL, *ee = NULL;
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_OCSP_CertId *id = NULL;
    HITLS_X509_Cert *ca2 = NULL, *ee2 = NULL;
    HITLS_OCSP_CertId *id2 = NULL;
    BSL_Buffer n = {0}, k = {0}, n2 = {0}, k2 = {0}, s = {0}, s2 = {0};

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERTID_CA_A, &ca), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERTID_EE_A, &ee), HITLS_PKI_SUCCESS);

    /* Group 2: issuers share a name but use different keys. */
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, group == 2 ? CERTID_CA_SAME_NAME : CERTID_CA_SAME_KEY, &ca2), 0);

    /* Group 2: issuers share a name but use different keys. */
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, group == 2 ? CERTID_EE_SAME_NAME : CERTID_EE_SAME_KEY, &ee2), 0);

    md = CRYPT_EAL_MdNewCtx(alg);
    ASSERT_TRUE(md != NULL);

    id = HITLS_OCSP_CertIdNewFromCert(md, ee, ca);
    id2 = HITLS_OCSP_CertIdNewFromCert(md, ee2, ca2);
    ASSERT_TRUE(id != NULL && id2 != NULL);

    /* Check field differences for same-name/different-key and different-name/same-key issuers. */
    ASSERT_EQ(HITLS_OCSP_CertIdGetInfo(id, NULL, &n, &k, &s), 0);

    ASSERT_EQ(HITLS_OCSP_CertIdGetInfo(id2, NULL, &n2, &k2, &s2), 0);
    ASSERT_EQ(n.dataLen, n2.dataLen);
    ASSERT_EQ(k.dataLen, k2.dataLen);
    ASSERT_EQ(n.dataLen, alg == CRYPT_MD_SHA1 ? 20 : 32); /* 20/32 bytes: SHA-1/SHA-256 digest lengths. */
    ASSERT_EQ(k.dataLen, n.dataLen);
    ASSERT_EQ(s.dataLen, 1);
    ASSERT_EQ(s2.dataLen, 1);
    ASSERT_EQ(s.data[0], 1);
    ASSERT_EQ(s2.data[0], 1);

    /* Group 2: issuers share a name but use different keys. */
    ASSERT_EQ(memcmp(n.data, n2.data, n.dataLen) == 0, group == 2);

    /* Group 3: issuers share a key but use different names. */
    ASSERT_EQ(memcmp(k.data, k2.data, k.dataLen) == 0, group == 3);

    ASSERT_EQ(HITLS_OCSP_CertIdCmp(id, id2), 1);

EXIT:
    HITLS_OCSP_CertIdFree(id2);
    HITLS_X509_CertFree(ee2);
    HITLS_X509_CertFree(ca2);
    HITLS_OCSP_CertIdFree(id);
    CRYPT_EAL_MdFreeCtx(md);
    HITLS_X509_CertFree(ee);
    HITLS_X509_CertFree(ca);
    BSL_ERR_ClearError();
}
/* END_CASE */
