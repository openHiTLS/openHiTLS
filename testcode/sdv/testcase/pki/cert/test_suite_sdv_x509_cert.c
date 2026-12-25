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

#include "bsl_sal.h"
#include "bsl_err.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "stub_utils.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_csr.h"
#include "hitls_pki_crl.h"
#include "hitls_pki_errno.h"
#include "crypt_errno.h"
#include "crypt_eal_pkey.h"
#include "hitls_pki_utils.h"
#include "hitls_pki_types.h"
#include "bsl_types.h"
#include "bsl_log.h"
#include "hitls_cert_local.h"
#include "bsl_init.h"
#include "bsl_obj_internal.h"
#include "sal_time.h"
#include "sal_file.h"
#include "crypt_codecskey.h"
#include "crypt_eal_codecs.h"
#include "crypt_eal_provider.h"
#include "crypt_eal_rand.h"
#include "crypt_util_rand.h"
#include "hitls_x509_local.h"
#include "stub_utils.h"
#include "test.h"
#include "hitls_pki_x509.h"
#include "hitls_x509_verify.h"
#include "bsl_bytes.h"
#ifdef HITLS_BSL_PEM
#include "bsl_pem_internal.h"
#endif
/* END_HEADER */

/* ============================================================================
 * Stub Definitions
 * ============================================================================ */
#if defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_CRYPTO_PROVIDER)
STUB_DEFINE_RET1(void *, BSL_SAL_Malloc, uint32_t);
#endif
STUB_DEFINE_RET2(int32_t, HITLS_X509_ParseCertTbs, BSL_ASN1_Buffer *, HITLS_X509_Cert *);

#if defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_CRYPTO_PROVIDER)
#define HITLS_X509_SHA256_LIB_NAME "provider_sha256." BSL_SAL_DL_EXT
#define HITLS_X509_SHA256_PROVIDER_PATH "provider_test_data/path2"

static CRYPT_EAL_LibCtx *X509_LoadSha256ProviderWithDefault(void)
{
    CRYPT_EAL_LibCtx *libCtx = NULL;
    int32_t ret = CRYPT_EAL_RandInit(CRYPT_RAND_SHA256, NULL, NULL, NULL, 0);
    if (ret != CRYPT_SUCCESS && ret != CRYPT_EAL_ERR_DRBG_REPEAT_INIT) {
        ASSERT_EQ(ret, CRYPT_SUCCESS);
    }

    libCtx = CRYPT_EAL_LibCtxNew();
    ASSERT_TRUE(libCtx != NULL);

    ASSERT_EQ(CRYPT_EAL_ProviderSetLoadPath(libCtx, HITLS_X509_SHA256_PROVIDER_PATH), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_ProviderLoad(libCtx, 0, HITLS_X509_SHA256_LIB_NAME, NULL, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_ProviderLoad(libCtx, 0, "default", NULL, NULL), CRYPT_SUCCESS);
    return libCtx;

EXIT:
    CRYPT_EAL_LibCtxFree(libCtx);
    return NULL;
}
#endif

static uint32_t g_certSerialMemAllocCount = 0;
static uint32_t g_certSerialMemFreeCount = 0;

static void *CertSerialMemMalloc(uint32_t size)
{
    void *ptr = malloc((size_t)size);
    if (ptr != NULL) {
        g_certSerialMemAllocCount++;
    }
    return ptr;
}

static void CertSerialMemFree(void *ptr)
{
    if (ptr != NULL) {
        g_certSerialMemFreeCount++;
    }
    free(ptr);
}

static int32_t CertSerialMemTrackStart(void)
{
    g_certSerialMemAllocCount = 0;
    g_certSerialMemFreeCount = 0;
    int32_t ret = BSL_SAL_CallBack_Ctrl(BSL_SAL_MEM_MALLOC, CertSerialMemMalloc);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    return BSL_SAL_CallBack_Ctrl(BSL_SAL_MEM_FREE, CertSerialMemFree);
}

static void CertSerialMemTrackStop(void)
{
#ifdef HITLS_BSL_SAL_MEM
    (void)BSL_SAL_CallBack_Ctrl(BSL_SAL_MEM_MALLOC, NULL);
    (void)BSL_SAL_CallBack_Ctrl(BSL_SAL_MEM_FREE, NULL);
#else
    TestMemInit();
#endif
}

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_FUNC_TC001(int format, char *path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    HITLS_X509_Cert *cert = NULL;
    int32_t ret = HITLS_X509_CertParseFile(format, path, &cert);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test   SDV_X509_CERT_PARSE_COMPOSITE_FORMAT_TC001
 * @title  Parse a composite certificate and verify its public-key and signature algorithm identifiers.
 * @precon HITLS_PKI_X509_CRT_PARSE and HITLS_CRYPTO_COMPOSITE_SIGN are enabled.
 * @brief  Parse the PEM certificate, extract its subject public key and signature algorithm,
 *         then verify the public key type is composite and both identifiers match the expected OID.
 * @expect Certificate parsing succeeds, the extracted public key is composite, and the public-key
 *         parameter OID and certificate signature algorithm OID both equal expOid.
 */
/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_COMPOSITE_FORMAT_TC001(char *path, int expOid)
{
#if !defined(HITLS_PKI_X509_CRT_PARSE) || !defined(HITLS_CRYPTO_COMPOSITE_SIGN)
    (void)path;
    (void)expOid;
    SKIP_TEST();
#else
    HITLS_X509_Cert *cert = NULL;
    CRYPT_EAL_PkeyCtx *pubKey = NULL;
    int32_t signAlg = 0;

    TestMemInit();
    BSL_GLOBAL_Init();
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, path, &cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_PUBKEY, &pubKey, 0), HITLS_PKI_SUCCESS);
    ASSERT_NE(pubKey, NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(pubKey), CRYPT_PKEY_COMPOSITE);
    ASSERT_EQ(CRYPT_EAL_PkeyGetParaId(pubKey), expOid);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_SIGNALG, &signAlg, sizeof(signAlg)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(signAlg, expOid);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pubKey);
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
#endif
}
/* END_CASE */

/**
 * @test   SDV_X509_CERT_PARSE_COMPOSITE_NEGATIVE_TC001
 * @title  Reject a composite certificate whose signature AlgorithmIdentifier carries an explicit NULL parameter.
 * @precon HITLS_PKI_X509_CRT_PARSE and HITLS_CRYPTO_COMPOSITE_SIGN are enabled.
 * @brief
 *   1. Load a pre-generated malformed composite PEM certificate sample from testdata.
 *   2. Parse the malformed certificate file and verify the parser rejects it.
 * @expect
 *   1. Composite certificate parsing fails with expRet.
 *   2. No usable certificate object is returned.
 */
/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_COMPOSITE_NEGATIVE_TC001(char *path, int expRet)
{
#if !defined(HITLS_PKI_X509_CRT_PARSE) || !defined(HITLS_CRYPTO_COMPOSITE_SIGN)
    (void)path;
    (void)expRet;
    SKIP_TEST();
#else
    HITLS_X509_Cert *cert = NULL;
    TestMemInit();
    BSL_GLOBAL_Init();

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, path, &cert), expRet);
    ASSERT_TRUE(cert == NULL);
EXIT:
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
#endif
}
/* END_CASE */

/**
 * @test SDV_X509_CERT_PARSE_NO_NUL_TERMINATOR_TC001
 * title 1. Test parsing a PEM certificate buffer whose byte after encode.dataLen is nonzero.
 *       2. Verify CertParseBuff uses encode.dataLen as the boundary and does not require a trailing '\0'.
 *
 */
/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_NO_NUL_TERMINATOR_TC001(char *path)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    uint8_t *fileData = NULL;
    uint32_t fileLen = 0;
    uint8_t *noNulData = NULL;
    BSL_Buffer encode = {0};
    HITLS_X509_Cert *cert = NULL;

    ASSERT_EQ(BSL_SAL_ReadFile(path, &fileData, &fileLen), BSL_SUCCESS);
    ASSERT_TRUE(fileData != NULL && fileLen > 0);

    /*
     * Test point: build a PEM buffer whose byte after encode.dataLen is nonzero.
     * CertParseBuff must parse strictly within encode.dataLen and must not depend on a trailing '\0'.
     */
    noNulData = BSL_SAL_Malloc(strlen((const char *)fileData));
    ASSERT_TRUE(noNulData != NULL);
    memcpy(noNulData, fileData, strlen((const char *)fileData));

    encode.data = noNulData;
    encode.dataLen = strlen((const char *)fileData);
    /* Verify the PEM certificate buffer can still be parsed when the out-of-range sentinel is not '\0'. */
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_PEM, &encode, &cert), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(cert != NULL);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_SAL_Free(fileData);
    BSL_SAL_Free(noNulData);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/**
 * @test SDV_X509_CERT_PARSE_UNKNOWN_NO_NUL_TERMINATOR_TC001
 * title 1. Test parsing PEM and DER certificate buffers with UNKNOWN format and no trailing '\0'.
 *       2. Test both CertParseBuff and ProviderCertParseBuff use encode.dataLen as the parsing boundary.
 *
 */
/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_UNKNOWN_NO_NUL_TERMINATOR_TC001(int isProvider, char *path)
{
#ifndef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        (void)path;
        SKIP_TEST();
    }
#endif
    TestMemInit();
    BSL_GLOBAL_Init();
    uint8_t *fileData = NULL;
    uint32_t fileLen = 0;
    uint8_t *noNulData = NULL;
    BSL_Buffer encode = {0};
    HITLS_X509_Cert *cert = NULL;

    ASSERT_EQ(BSL_SAL_ReadFile(path, &fileData, &fileLen), BSL_SUCCESS);
    ASSERT_TRUE(fileData != NULL && fileLen > 0);

    /*
     * Test point: append a nonzero sentinel after dataLen. UNKNOWN format must identify PEM or DER from
     * encode.dataLen bytes only and must not read the sentinel as a string terminator or input byte.
     */
    noNulData = BSL_SAL_Malloc(fileLen + 1);
    ASSERT_TRUE(noNulData != NULL);
    memcpy(noNulData, fileData, fileLen);
    noNulData[fileLen] = 0xA5;
    ASSERT_TRUE(noNulData[fileLen] != 0);
    encode.data = noNulData;
    encode.dataLen = fileLen;

#ifdef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        /* Test point: provider format NULL maps to BSL_FORMAT_UNKNOWN. */
        ASSERT_EQ(HITLS_X509_ProviderCertParseBuff(NULL, NULL, NULL, &encode, &cert), HITLS_PKI_SUCCESS);
    } else
#endif
    {
        /* Test point: non-provider BSL_FORMAT_UNKNOWN auto-detects PEM or DER content. */
        ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_UNKNOWN, &encode, &cert), HITLS_PKI_SUCCESS);
    }
    ASSERT_TRUE(cert != NULL);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_SAL_Free(fileData);
    BSL_SAL_Free(noNulData);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_PUBKEY_FUNC_TC002(int pkeyId, int format, char *path, Hex *key)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(format, path, &cert), HITLS_PKI_SUCCESS);
    void *pkey = cert->tbs.ealPubKey;
    uint8_t buf[68] = {0};
    CRYPT_EAL_PkeyPub pubKey = {.id = pkeyId, .key.xmssPub = {.seed = buf + 4 + 32,
        .root = buf + 4, .len = 32}};
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey, &pubKey), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("root", pubKey.key.xmssPub.root, 32, key->x + 4, (key->len - 4) / 2);
    ASSERT_COMPARE("seed", pubKey.key.xmssPub.seed, 32, key->x + 36, (key->len - 4) / 2);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_XMSS_XDR_ALG_TYPE, buf, 4), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("xdr", buf, 4, key->x, 4);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_VERSION_FUNC_TC001(char *path, int version)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(cert->tbs.version, version);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_SERIALNUM_FUNC_TC001(char *path, Hex *serialNum)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(cert->tbs.serialNum.tag, 2);
    ASSERT_COMPARE("serialNum", cert->tbs.serialNum.buff, cert->tbs.serialNum.len,
        serialNum->x, serialNum->len);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_TBS_SIGNALG_FUNC_TC001(char *path, int signAlg,
    int rsaPssHash, int rsaPssMgf1, int rsaPssSaltLen)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);

    ASSERT_EQ(cert->tbs.signAlgId.algId, signAlg);
    ASSERT_EQ(cert->tbs.signAlgId.rsaPssParam.mdId, rsaPssHash);
    ASSERT_EQ(cert->tbs.signAlgId.rsaPssParam.mgfId, rsaPssMgf1);
    ASSERT_EQ(cert->tbs.signAlgId.rsaPssParam.saltLen, rsaPssSaltLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_ISSUERNAME_FUNC_TC001(char *path, int count,
    Hex *type1, int tag1, Hex *value1,
    Hex *type2, int tag2, Hex *value2,
    Hex *type3, int tag3, Hex *value3,
    Hex *type4, int tag4, Hex *value4,
    Hex *type5, int tag5, Hex *value5,
    Hex *type6, int tag6, Hex *value6)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);

    BSL_ASN1_Buffer expAsan1Arr[] = {
        {6, type1->len, type1->x}, {(uint8_t)tag1, value1->len, value1->x},
        {6, type2->len, type2->x}, {(uint8_t)tag2, value2->len, value2->x},
        {6, type3->len, type3->x}, {(uint8_t)tag3, value3->len, value3->x},
        {6, type4->len, type4->x}, {(uint8_t)tag4, value4->len, value4->x},
        {6, type5->len, type5->x}, {(uint8_t)tag5, value5->len, value5->x},
        {6, type6->len, type6->x}, {(uint8_t)tag6, value6->len, value6->x},
    };
    ASSERT_EQ(BSL_LIST_COUNT(cert->tbs.issuerName), count);
    HITLS_X509_NameNode **nameNode = NULL;
    nameNode = BSL_LIST_First(cert->tbs.issuerName);
    for (int i = 0; i < count; i += 2) {
        ASSERT_NE((*nameNode), NULL);
        ASSERT_EQ((*nameNode)->layer, 1);
        ASSERT_EQ((*nameNode)->nameType.tag, 0);
        ASSERT_EQ((*nameNode)->nameType.buff, NULL);
        ASSERT_EQ((*nameNode)->nameType.len, 0);
        ASSERT_EQ((*nameNode)->nameValue.tag, 0);
        ASSERT_EQ((*nameNode)->nameValue.buff, NULL);
        ASSERT_EQ((*nameNode)->nameValue.len, 0);

        nameNode = BSL_LIST_Next(cert->tbs.issuerName);
        ASSERT_NE((*nameNode), NULL);
        ASSERT_EQ((*nameNode)->layer, 2);
        ASSERT_EQ((*nameNode)->nameType.tag, expAsan1Arr[i].tag);
        ASSERT_COMPARE("nameType", (*nameNode)->nameType.buff, (*nameNode)->nameType.len,
            expAsan1Arr[i].buff, expAsan1Arr[i].len);

        ASSERT_EQ((*nameNode)->nameValue.tag, expAsan1Arr[i + 1].tag);
        ASSERT_COMPARE("nameVlaue", (*nameNode)->nameValue.buff, (*nameNode)->nameValue.len,
            expAsan1Arr[i + 1].buff, expAsan1Arr[i + 1].len);
        nameNode = BSL_LIST_Next(cert->tbs.issuerName);
    }
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_ISSUERNAME_FUNC_TC002(char *path, int count,
    Hex *type1, int tag1, Hex *value1)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    BSL_ASN1_Buffer expAsan1Arr[] = {
        {6, type1->len, type1->x}, {(uint8_t)tag1, value1->len, value1->x}
    };
    ASSERT_EQ(BSL_LIST_COUNT(cert->tbs.issuerName), count);
    HITLS_X509_NameNode **nameNode = NULL;
    nameNode = BSL_LIST_First(cert->tbs.issuerName);
    for (int i = 0; i < count; i += 2) {
        ASSERT_NE((*nameNode), NULL);
        ASSERT_EQ((*nameNode)->layer, 1);
        ASSERT_EQ((*nameNode)->nameType.tag, 0);
        ASSERT_EQ((*nameNode)->nameType.buff, NULL);
        ASSERT_EQ((*nameNode)->nameType.len, 0);
        ASSERT_EQ((*nameNode)->nameValue.tag, 0);
        ASSERT_EQ((*nameNode)->nameValue.buff, NULL);
        ASSERT_EQ((*nameNode)->nameValue.len, 0);

        nameNode = BSL_LIST_Next(cert->tbs.issuerName);
        ASSERT_NE((*nameNode), NULL);
        ASSERT_EQ((*nameNode)->layer, 2);
        ASSERT_EQ((*nameNode)->nameType.tag, expAsan1Arr[i].tag);
        ASSERT_COMPARE("nameType", (*nameNode)->nameType.buff, (*nameNode)->nameType.len,
            expAsan1Arr[i].buff, expAsan1Arr[i].len);

        ASSERT_EQ((*nameNode)->nameValue.tag, expAsan1Arr[i + 1].tag);
        ASSERT_COMPARE("nameVlaue", (*nameNode)->nameValue.buff, (*nameNode)->nameValue.len,
            expAsan1Arr[i + 1].buff, expAsan1Arr[i + 1].len);
        nameNode = BSL_LIST_Next(cert->tbs.issuerName);
    }
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_ISSUERNAME_FUNC_TC003(char *path, int count,
    Hex *type1, int tag1, Hex *value1,
    Hex *type2, int tag2, Hex *value2,
    Hex *type3, int tag3, Hex *value3,
    Hex *type4, int tag4, Hex *value4,
    Hex *type5, int tag5, Hex *value5)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);

    BSL_ASN1_Buffer expAsan1Arr[] = {
        {6, type1->len, type1->x}, {(uint8_t)tag1, value1->len, value1->x},
        {6, type2->len, type2->x}, {(uint8_t)tag2, value2->len, value2->x},
        {6, type3->len, type3->x}, {(uint8_t)tag3, value3->len, value3->x},
        {6, type4->len, type4->x}, {(uint8_t)tag4, value4->len, value4->x},
        {6, type5->len, type5->x}, {(uint8_t)tag5, value5->len, value5->x}
    };
    ASSERT_EQ(BSL_LIST_COUNT(cert->tbs.issuerName), count);
    HITLS_X509_NameNode **nameNode = NULL;
    nameNode = BSL_LIST_First(cert->tbs.issuerName);
    for (int i = 0; i < count; i += 2) {
        ASSERT_NE((*nameNode), NULL);
        ASSERT_EQ((*nameNode)->layer, 1);
        ASSERT_EQ((*nameNode)->nameType.tag, 0);
        ASSERT_EQ((*nameNode)->nameType.buff, NULL);
        ASSERT_EQ((*nameNode)->nameType.len, 0);
        ASSERT_EQ((*nameNode)->nameValue.tag, 0);
        ASSERT_EQ((*nameNode)->nameValue.buff, NULL);
        ASSERT_EQ((*nameNode)->nameValue.len, 0);

        nameNode = BSL_LIST_Next(cert->tbs.issuerName);
        ASSERT_NE((*nameNode), NULL);
        ASSERT_EQ((*nameNode)->layer, 2);
        ASSERT_EQ((*nameNode)->nameType.tag, expAsan1Arr[i].tag);
        ASSERT_COMPARE("nameType", (*nameNode)->nameType.buff, (*nameNode)->nameType.len,
            expAsan1Arr[i].buff, expAsan1Arr[i].len);

        ASSERT_EQ((*nameNode)->nameValue.tag, expAsan1Arr[i + 1].tag);
        ASSERT_COMPARE("nameVlaue", (*nameNode)->nameValue.buff, (*nameNode)->nameValue.len,
            expAsan1Arr[i + 1].buff, expAsan1Arr[i + 1].len);
        nameNode = BSL_LIST_Next(cert->tbs.issuerName);
    }
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_TIME_FUNC_TC001(char *path)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_X509_ERR_CHECK_TAG);

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_START_TIME_FUNC_TC001(char *path,
    int year, int month, int day, int hour, int minute, int second)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);

    ASSERT_EQ(cert->tbs.validTime.start.year, year);
    ASSERT_EQ(cert->tbs.validTime.start.month, month);
    ASSERT_EQ(cert->tbs.validTime.start.day, day);
    ASSERT_EQ(cert->tbs.validTime.start.hour, hour);
    ASSERT_EQ(cert->tbs.validTime.start.minute, minute);
    ASSERT_EQ(cert->tbs.validTime.start.second, second);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERTPEM_PARSE_START_TIME_FUNC_TC001(char *path,
    int year, int month, int day, int hour, int minute, int second)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, path, &cert), HITLS_PKI_SUCCESS);

    ASSERT_EQ(cert->tbs.validTime.start.year, year);
    ASSERT_EQ(cert->tbs.validTime.start.month, month);
    ASSERT_EQ(cert->tbs.validTime.start.day, day);
    ASSERT_EQ(cert->tbs.validTime.start.hour, hour);
    ASSERT_EQ(cert->tbs.validTime.start.minute, minute);
    ASSERT_EQ(cert->tbs.validTime.start.second, second);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERTPEM_PARSE_END_TIME_FUNC_TC001(char *path,
    int year, int month, int day, int hour, int minute, int second)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, path, &cert), HITLS_PKI_SUCCESS);

    ASSERT_EQ(cert->tbs.validTime.end.year, year);
    ASSERT_EQ(cert->tbs.validTime.end.month, month);
    ASSERT_EQ(cert->tbs.validTime.end.day, day);
    ASSERT_EQ(cert->tbs.validTime.end.hour, hour);
    ASSERT_EQ(cert->tbs.validTime.end.minute, minute);
    ASSERT_EQ(cert->tbs.validTime.end.second, second);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_END_TIME_FUNC_TC001(char *path,
    int year, int month, int day, int hour, int minute, int second)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);

    ASSERT_EQ(cert->tbs.validTime.end.year, year);
    ASSERT_EQ(cert->tbs.validTime.end.month, month);
    ASSERT_EQ(cert->tbs.validTime.end.day, day);
    ASSERT_EQ(cert->tbs.validTime.end.hour, hour);
    ASSERT_EQ(cert->tbs.validTime.end.minute, minute);
    ASSERT_EQ(cert->tbs.validTime.end.second, second);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_SUBJECTNAME_FUNC_TC001(char *path, int count,
    Hex *type1, int tag1, Hex *value1,
    Hex *type2, int tag2, Hex *value2,
    Hex *type3, int tag3, Hex *value3,
    Hex *type4, int tag4, Hex *value4,
    Hex *type5, int tag5, Hex *value5,
    Hex *type6, int tag6, Hex *value6)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);

    BSL_ASN1_Buffer expAsan1Arr[] = {
        {6, type1->len, type1->x}, {(uint8_t)tag1, value1->len, value1->x},
        {6, type2->len, type2->x}, {(uint8_t)tag2, value2->len, value2->x},
        {6, type3->len, type3->x}, {(uint8_t)tag3, value3->len, value3->x},
        {6, type4->len, type4->x}, {(uint8_t)tag4, value4->len, value4->x},
        {6, type5->len, type5->x}, {(uint8_t)tag5, value5->len, value5->x},
        {6, type6->len, type6->x}, {(uint8_t)tag6, value6->len, value6->x},
    };
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_EQ(BSL_LIST_COUNT(cert->tbs.subjectName), count);
    HITLS_X509_NameNode **nameNode = NULL;
    nameNode = BSL_LIST_First(cert->tbs.subjectName);
    for (int i = 0; i < count; i += 2) {
        ASSERT_NE((*nameNode), NULL);
        ASSERT_EQ((*nameNode)->layer, 1);
        ASSERT_EQ((*nameNode)->nameType.tag, 0);
        ASSERT_EQ((*nameNode)->nameType.buff, NULL);
        ASSERT_EQ((*nameNode)->nameType.len, 0);
        ASSERT_EQ((*nameNode)->nameValue.tag, 0);
        ASSERT_EQ((*nameNode)->nameValue.buff, NULL);
        ASSERT_EQ((*nameNode)->nameValue.len, 0);

        nameNode = BSL_LIST_Next(cert->tbs.subjectName);
        ASSERT_NE((*nameNode), NULL);
        ASSERT_EQ((*nameNode)->layer, 2);
        ASSERT_EQ((*nameNode)->nameType.tag, expAsan1Arr[i].tag);
        ASSERT_COMPARE("nameType", (*nameNode)->nameType.buff, (*nameNode)->nameType.len,
            expAsan1Arr[i].buff, expAsan1Arr[i].len);

        ASSERT_EQ((*nameNode)->nameValue.tag, expAsan1Arr[i + 1].tag);
        ASSERT_COMPARE("nameVlaue", (*nameNode)->nameValue.buff, (*nameNode)->nameValue.len,
            expAsan1Arr[i + 1].buff, expAsan1Arr[i + 1].len);
        nameNode = BSL_LIST_Next(cert->tbs.subjectName);
    }
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_SUBJECTNAME_FUNC_TC002(char *path, int count,
    Hex *type1, int tag1, Hex *value1)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);

    BSL_ASN1_Buffer expAsan1Arr[] = {
        {6, type1->len, type1->x}, {(uint8_t)tag1, value1->len, value1->x}
    };
    ASSERT_EQ(BSL_LIST_COUNT(cert->tbs.subjectName), count);
    HITLS_X509_NameNode **nameNode = NULL;
    nameNode = BSL_LIST_First(cert->tbs.subjectName);
    for (int i = 0; i < count; i += 2) {
        ASSERT_NE((*nameNode), NULL);
        ASSERT_EQ((*nameNode)->layer, 1);
        ASSERT_EQ((*nameNode)->nameType.tag, 0);
        ASSERT_EQ((*nameNode)->nameType.buff, NULL);
        ASSERT_EQ((*nameNode)->nameType.len, 0);
        ASSERT_EQ((*nameNode)->nameValue.tag, 0);
        ASSERT_EQ((*nameNode)->nameValue.buff, NULL);
        ASSERT_EQ((*nameNode)->nameValue.len, 0);

        nameNode = BSL_LIST_Next(cert->tbs.subjectName);
        ASSERT_NE((*nameNode), NULL);
        ASSERT_EQ((*nameNode)->layer, 2);
        ASSERT_EQ((*nameNode)->nameType.tag, expAsan1Arr[i].tag);
        ASSERT_COMPARE("nameType", (*nameNode)->nameType.buff, (*nameNode)->nameType.len,
            expAsan1Arr[i].buff, expAsan1Arr[i].len);

        ASSERT_EQ((*nameNode)->nameValue.tag, expAsan1Arr[i + 1].tag);
        ASSERT_COMPARE("nameVlaue", (*nameNode)->nameValue.buff, (*nameNode)->nameValue.len,
            expAsan1Arr[i + 1].buff, expAsan1Arr[i + 1].len);
        nameNode = BSL_LIST_Next(cert->tbs.subjectName);
    }
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_SUBJECTNAME_FUNC_TC003(char *path, int count,
    Hex *type1, int tag1, Hex *value1,
    Hex *type2, int tag2, Hex *value2,
    Hex *type3, int tag3, Hex *value3,
    Hex *type4, int tag4, Hex *value4,
    Hex *type5, int tag5, Hex *value5)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);

    BSL_ASN1_Buffer expAsan1Arr[] = {
        {6, type1->len, type1->x}, {(uint8_t)tag1, value1->len, value1->x},
        {6, type2->len, type2->x}, {(uint8_t)tag2, value2->len, value2->x},
        {6, type3->len, type3->x}, {(uint8_t)tag3, value3->len, value3->x},
        {6, type4->len, type4->x}, {(uint8_t)tag4, value4->len, value4->x},
        {6, type5->len, type5->x}, {(uint8_t)tag5, value5->len, value5->x}
    };
    ASSERT_EQ(BSL_LIST_COUNT(cert->tbs.subjectName), count);
    HITLS_X509_NameNode **nameNode = NULL;
    nameNode = BSL_LIST_First(cert->tbs.subjectName);
    for (int i = 0; i < count; i += 2) {
        ASSERT_NE((*nameNode), NULL);
        ASSERT_EQ((*nameNode)->layer, 1);
        ASSERT_EQ((*nameNode)->nameType.tag, 0);
        ASSERT_EQ((*nameNode)->nameType.buff, NULL);
        ASSERT_EQ((*nameNode)->nameType.len, 0);
        ASSERT_EQ((*nameNode)->nameValue.tag, 0);
        ASSERT_EQ((*nameNode)->nameValue.buff, NULL);
        ASSERT_EQ((*nameNode)->nameValue.len, 0);

        nameNode = BSL_LIST_Next(cert->tbs.subjectName);
        ASSERT_NE((*nameNode), NULL);
        ASSERT_EQ((*nameNode)->layer, 2);
        ASSERT_EQ((*nameNode)->nameType.tag, expAsan1Arr[i].tag);
        ASSERT_COMPARE("nameType", (*nameNode)->nameType.buff, (*nameNode)->nameType.len,
            expAsan1Arr[i].buff, expAsan1Arr[i].len);

        ASSERT_EQ((*nameNode)->nameValue.tag, expAsan1Arr[i + 1].tag);
        ASSERT_COMPARE("nameVlaue", (*nameNode)->nameValue.buff, (*nameNode)->nameValue.len,
            expAsan1Arr[i + 1].buff, expAsan1Arr[i + 1].len);
        nameNode = BSL_LIST_Next(cert->tbs.subjectName);
    }
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_CTRL_FUNC_TC001(char *path, int expRawDataLen, int expSignAlg, int expSignMdAlg,
    int expKuDigitailSign, int expKuCertSign, int expKuKeyAgreement, int expKeyUsage)
{
    HITLS_X509_Cert *cert = NULL;
    uint32_t keyUsage = 0;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);
    int32_t rawDataLen;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ENCODELEN, &rawDataLen, sizeof(rawDataLen)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(rawDataLen, expRawDataLen);

    uint8_t *rawData = NULL;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ENCODE, &rawData, 0), HITLS_PKI_SUCCESS);
    ASSERT_NE(rawData, NULL);

    void *ealKey = NULL;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_PUBKEY, &ealKey, 0), HITLS_PKI_SUCCESS);
    ASSERT_NE(ealKey, NULL);
    CRYPT_EAL_PkeyFreeCtx(ealKey);

    int32_t alg = 0;
    int32_t mdAlg = 0;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_SIGNALG, &alg, sizeof(alg)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(alg, expSignAlg);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_SIGN_MDALG, &mdAlg, sizeof(mdAlg) - 1), HITLS_X509_ERR_INVALID_PARAM);
    TestErrClear();
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_SIGN_MDALG, &mdAlg, sizeof(mdAlg)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(mdAlg, expSignMdAlg);

    int32_t ref = 0;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_REF_UP, &ref, sizeof(ref)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(ref, 2);
    HITLS_X509_CertFree(cert);

    int32_t ret = HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_KUSAGE, &keyUsage, sizeof(keyUsage));
    ASSERT_TRUE(ret == HITLS_PKI_SUCCESS || ret == HITLS_X509_ERR_KU_IS_NONE);
    if (ret != HITLS_X509_ERR_KU_IS_NONE) {
        ASSERT_EQ(keyUsage, expKeyUsage);
        ASSERT_EQ((keyUsage & HITLS_X509_EXT_KU_DIGITAL_SIGN) != 0, expKuDigitailSign);
        ASSERT_EQ((keyUsage & HITLS_X509_EXT_KU_KEY_CERT_SIGN) != 0, expKuCertSign);
        ASSERT_EQ((keyUsage & HITLS_X509_EXT_KU_KEY_AGREEMENT) != 0, expKuKeyAgreement);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_CTRL_FUNC_TC002(char *path, char *expectedSerialNum, char *expectedSubjectName,
    char *expectedIssueName, char *expectedBeforeTime, char *expectedAfterTime)
{
    HITLS_X509_Cert *cert = NULL;
    BSL_Buffer subjectName = { NULL, 0 };
    BSL_Buffer issuerName = { NULL, 0 };
    BSL_Buffer serialNum = { NULL, 0 };
    BSL_Buffer beforeTime = { NULL, 0 };
    BSL_Buffer afterTime = { NULL, 0 };

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_SUBJECT_DN_STR, &subjectName, sizeof(BSL_Buffer)), 0);
    ASSERT_NE(subjectName.data, NULL);
    ASSERT_EQ(subjectName.dataLen, strlen(expectedSubjectName));
    ASSERT_EQ(strcmp((char *)subjectName.data, expectedSubjectName), 0);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ISSUER_DN_STR, &issuerName, sizeof(BSL_Buffer)), 0);
    ASSERT_NE(issuerName.data, NULL);
    ASSERT_EQ(issuerName.dataLen, strlen(expectedIssueName));
    ASSERT_EQ(strcmp((char *)issuerName.data, expectedIssueName), 0);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_SERIALNUM_STR, &serialNum, sizeof(BSL_Buffer)), 0);
    ASSERT_NE(serialNum.data, NULL);
    ASSERT_EQ(serialNum.dataLen, strlen(expectedSerialNum));
    ASSERT_EQ(strcmp((char *)serialNum.data, expectedSerialNum), 0);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_BEFORE_TIME_STR, &beforeTime, sizeof(BSL_Buffer)), 0);
    ASSERT_NE(beforeTime.data, NULL);
    ASSERT_EQ(beforeTime.dataLen, strlen(expectedBeforeTime));
    ASSERT_EQ(strcmp((char *)beforeTime.data, expectedBeforeTime), 0);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_AFTER_TIME_STR, &afterTime, sizeof(BSL_Buffer)), 0);
    ASSERT_NE(afterTime.data, NULL);
    ASSERT_EQ (afterTime.dataLen, strlen(expectedAfterTime));
    ASSERT_EQ(strcmp((char *)afterTime.data, expectedAfterTime), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
    BSL_SAL_FREE(subjectName.data);
    BSL_SAL_FREE(issuerName.data);
    BSL_SAL_FREE(serialNum.data);
    BSL_SAL_FREE(beforeTime.data);
    BSL_SAL_FREE(afterTime.data);
}

/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_CTRL_FUNC_TC003(void)
{
    TestMemInit();
    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    BSL_Buffer serialNum = { NULL, 0 };

    ASSERT_NE(cert, NULL);
    cert->tbs.serialNum.tag = BSL_ASN1_TAG_INTEGER;
    cert->tbs.serialNum.buff = BSL_SAL_Malloc(1);
    ASSERT_NE(cert->tbs.serialNum.buff, NULL);
    cert->tbs.serialNum.len = UINT32_MAX / 3 + 1;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_SERIALNUM_STR, &serialNum, sizeof(BSL_Buffer)),
        HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(serialNum.data, NULL);
EXIT:
    if (cert != NULL) {
        BSL_SAL_FREE(cert->tbs.serialNum.buff);
    }
    BSL_SAL_FREE(serialNum.data);
    HITLS_X509_CertFree(cert);
}
/* END_CASE */
// subkey
/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_PUBKEY_FUNC_TC001(char *path, char *path2)
{
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_Cert *cert2 = NULL;

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path2, &cert2), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_CheckSignature(cert2->tbs.ealPubKey, cert->tbs.tbsRawData, cert->tbs.tbsRawDataLen,
        &cert->signAlgId, &cert->signature), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(cert2);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_DUP_FUNC_TC001(char *path, int expSignAlg,
    int expKuDigitailSign, int expKuCertSign, int expKuKeyAgreement, int expKeyUsage)
{
    uint32_t keyUsage = 0;
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_Cert *dest = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);

    dest = HITLS_X509_CertDup(cert);
    ASSERT_NE(dest, NULL);

    int32_t alg = 0;
    ASSERT_EQ(HITLS_X509_CertCtrl(dest, HITLS_X509_GET_SIGNALG, &alg, sizeof(alg)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(alg, expSignAlg);

    int32_t ret = HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_KUSAGE, &keyUsage, sizeof(keyUsage));
    ASSERT_TRUE(ret == HITLS_PKI_SUCCESS || ret == HITLS_X509_ERR_KU_IS_NONE);
    if (ret != HITLS_X509_ERR_KU_IS_NONE) {
        ASSERT_EQ(keyUsage, expKeyUsage);
        ASSERT_EQ((keyUsage & HITLS_X509_EXT_KU_DIGITAL_SIGN) != 0, expKuDigitailSign);
        ASSERT_EQ((keyUsage & HITLS_X509_EXT_KU_KEY_CERT_SIGN) != 0, expKuCertSign);
        ASSERT_EQ((keyUsage & HITLS_X509_EXT_KU_KEY_AGREEMENT) != 0, expKuKeyAgreement);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(dest);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_EXT_ERROR_TC001(char *path, int ret)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), ret);

EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_EXTENSIONS_FUNC_TC001(char *path, int extNum, int isCA, int maxPathLen, int keyUsage,
    int cid1, Hex *oid1, int cr1, Hex *val1,
    int cid2, Hex *oid2, int cr2, Hex *val2,
    int cid3, Hex *oid3, int cr3, Hex *val3)
{
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_ExtEntry **node = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);
    HITLS_X509_CertExt *certExt = (HITLS_X509_CertExt *)cert->tbs.ext.extData;
    ASSERT_EQ(certExt->isCa, isCA);
    ASSERT_EQ(certExt->maxPathLen, maxPathLen);
    ASSERT_EQ(certExt->keyUsage, keyUsage);
    ASSERT_EQ(BSL_LIST_COUNT(cert->tbs.ext.extList), extNum);

    HITLS_X509_ExtEntry arr[] = {
        {cid1, {BSL_ASN1_TAG_OBJECT_ID, oid1->len, oid1->x}, cr1, {BSL_ASN1_TAG_OCTETSTRING, val1->len, val1->x}},
        {cid2, {BSL_ASN1_TAG_OBJECT_ID, oid2->len, oid2->x}, cr2, {BSL_ASN1_TAG_OCTETSTRING, val2->len, val2->x}},
        {cid3, {BSL_ASN1_TAG_OBJECT_ID, oid3->len, oid3->x}, cr3, {BSL_ASN1_TAG_OCTETSTRING, val3->len, val3->x}},
    };
    node = BSL_LIST_First(cert->tbs.ext.extList);
    for (int i = 0; i < 3; i++) { // Check the first 3 extensions
        ASSERT_NE((*node), NULL);
        ASSERT_EQ((*node)->critical, arr[i].critical);
        ASSERT_EQ((*node)->extnId.tag, arr[i].extnId.tag);
        ASSERT_COMPARE("oid", (*node)->extnId.buff, (*node)->extnId.len, arr[i].extnId.buff, arr[i].extnId.len);
        ASSERT_EQ((*node)->extnValue.tag, arr[i].extnValue.tag);
        ASSERT_COMPARE(
            "value", (*node)->extnValue.buff, (*node)->extnValue.len, arr[i].extnValue.buff, arr[i].extnValue.len);
        node = BSL_LIST_Next(cert->tbs.ext.extList);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

// sign alg
/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_SIGNALG_FUNC_TC001(char *path, int signAlg,
    int rsaPssHash, int rsaPssMgf1, int rsaPssSaltLen)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);

    ASSERT_EQ(cert->signAlgId.algId, signAlg);
    ASSERT_EQ(cert->signAlgId.rsaPssParam.mdId, rsaPssHash);
    ASSERT_EQ(cert->signAlgId.rsaPssParam.mgfId, rsaPssMgf1);
    ASSERT_EQ(cert->signAlgId.rsaPssParam.saltLen, rsaPssSaltLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

// signature
/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_SIGNATURE_FUNC_TC001(char *path, Hex *buff, int unusedBits)
{
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(cert->signature.len, buff->len);
    ASSERT_COMPARE("signature", cert->signature.buff, cert->signature.len, buff->x, buff->len);
    ASSERT_EQ(cert->signature.unusedBits, unusedBits);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_MUL_CERT_PARSE_FUNC_TC001(int format, char *path, int certNum)
{
    TestMemInit();
    HITLS_X509_List *list = NULL;
    int32_t ret = HITLS_X509_CertParseBundleFile(format, path, &list);
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(list), certNum);
EXIT:
    BSL_LIST_FREE(list, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_BUNDLE_BUFF_FUNC_TC001(int format, char *path, int certNum)
{
    TestMemInit();
    HITLS_X509_List *list = NULL;
    BSL_Buffer encodeData = {0};
    
    // Read certificate bundle file into buffer
    ASSERT_EQ(BSL_SAL_ReadFile(path, &encodeData.data, &encodeData.dataLen), BSL_SUCCESS);
    
    // Parse certificates from buffer
    ASSERT_EQ(HITLS_X509_CertParseBundleBuff(format, &encodeData, &list), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(list), certNum);
    ASSERT_TRUE(TestIsErrStackEmpty());
    
EXIT:
    BSL_LIST_FREE(list, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    BSL_SAL_Free(encodeData.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_PROVIDER_CERT_PARSE_BUNDLE_BUFF_FUNC_TC001(char *format, char *path, int certNum)
{
    TestMemInit();
    HITLS_X509_List *list = NULL;
    BSL_Buffer encodeData = {0};
    
    // Read certificate bundle file into buffer
    ASSERT_EQ(BSL_SAL_ReadFile(path, &encodeData.data, &encodeData.dataLen), BSL_SUCCESS);
    
    // Parse certificates from buffer using provider mechanism
    ASSERT_EQ(HITLS_X509_ProviderCertParseBundleBuff(NULL, NULL, format, &encodeData, &list), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(list), certNum);
    ASSERT_TRUE(TestIsErrStackEmpty());
    
EXIT:
    BSL_LIST_FREE(list, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    BSL_SAL_Free(encodeData.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_PROVIDER_CERT_PARSE_WITH_UNSUPPORTED_PROVIDER_TC001(char *attrName, char *format, char *path, int certNum)
{
#if !defined(HITLS_PKI_X509_CRT_PARSE) || !defined(HITLS_CRYPTO_PROVIDER)
    (void)attrName;
    (void)format;
    (void)path;
    (void)certNum;
    SKIP_TEST();
#else
    TestMemInit();
    BSL_GLOBAL_Init();
    CRYPT_EAL_LibCtx *libCtx = X509_LoadSha256ProviderWithDefault();
    HITLS_X509_List *list = NULL;
    ASSERT_TRUE(libCtx != NULL);

    ASSERT_EQ(HITLS_X509_ProviderCertParseBundleFile((HITLS_PKI_LibCtx *)libCtx, attrName, format, path, &list),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(list), certNum);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_LIST_FREE(list, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    CRYPT_EAL_RandDeinitEx(libCtx);
    CRYPT_EAL_LibCtxFree(libCtx);
    BSL_GLOBAL_DeInit();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_SET_VERIOSN_FUNC_TC001(void)
{
    TestMemInit();
    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);
    ASSERT_EQ(cert->tbs.version, HITLS_X509_VERSION_1);

    int32_t version = HITLS_X509_VERSION_2;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_VERSION, &version, sizeof(int32_t)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(cert->tbs.version, version);

    version = HITLS_X509_VERSION_3;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_VERSION, &version, sizeof(int32_t)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(cert->tbs.version, version);
    ASSERT_TRUE(TestIsErrStackEmpty());

    // valLen
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_VERSION, &version, 1), HITLS_X509_ERR_INVALID_PARAM);

    // val
    version = HITLS_X509_VERSION_3 + 1;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_VERSION, &version, sizeof(int32_t)),
              HITLS_X509_ERR_INVALID_PARAM);

EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_SET_SERIAL_FUNC_TC001(Hex *serial)
{
    TestMemInit();
    uint8_t *val = serial->x;
    uint32_t valLen = serial->len;

    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);
    ASSERT_EQ(cert->tbs.serialNum.len, 0);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_SERIALNUM, val, 0), HITLS_X509_ERR_CERT_INVALID_SERIAL_NUM);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_SERIALNUM, val, valLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(cert->tbs.serialNum.len, valLen);
    ASSERT_COMPARE("serial", cert->tbs.serialNum.buff, valLen, val, valLen);

EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_SET_TIME_FUNC_TC001(void)
{
    TestMemInit();
    BSL_TIME time = {2024, 8, 22, 1, 1, 0, 1, 0};
    BSL_TIME errorTime = {2025, 2, 30, 0, 0, 0, 0, 0};
    BSL_TIME utcTime = {2049, 12, 31, 23, 59, 0, 59, 0};
    BSL_TIME generalizedTime = {2050, 1, 1, 0, 0, 0, 0, 0};
    BSL_TIME maxGeneralizedTime = {9999, 12, 31, 23, 59, 0, 59, 0};

    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);
    ASSERT_EQ(cert->tbs.validTime.flag, 0);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_BEFORE_TIME, &time, 0), HITLS_X509_ERR_INVALID_PARAM);
    TestErrClear();
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_BEFORE_TIME, &errorTime, sizeof(BSL_TIME)),
        HITLS_X509_ERR_INVALID_PARAM);
    TestErrClear();

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_BEFORE_TIME, &time, sizeof(BSL_TIME)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE((cert->tbs.validTime.flag & BSL_TIME_BEFORE_SET) != 0);
    ASSERT_TRUE((cert->tbs.validTime.flag & BSL_TIME_BEFORE_IS_UTC) != 0);
    ASSERT_EQ(BSL_SAL_DateTimeCompare(&cert->tbs.validTime.start, &time, NULL), BSL_TIME_CMP_EQUAL);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_BEFORE_TIME, &generalizedTime, sizeof(BSL_TIME)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE((cert->tbs.validTime.flag & BSL_TIME_BEFORE_IS_UTC) == 0);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_AFTER_TIME, &time, sizeof(BSL_TIME)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE((cert->tbs.validTime.flag & BSL_TIME_AFTER_SET) != 0);
    ASSERT_EQ(BSL_SAL_DateTimeCompare(&cert->tbs.validTime.end, &time, NULL), BSL_TIME_CMP_EQUAL);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_AFTER_TIME, &utcTime, sizeof(BSL_TIME)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE((cert->tbs.validTime.flag & BSL_TIME_AFTER_IS_UTC) != 0);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_AFTER_TIME, &generalizedTime, sizeof(BSL_TIME)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE((cert->tbs.validTime.flag & BSL_TIME_AFTER_IS_UTC) == 0);

    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_AFTER_TIME, &maxGeneralizedTime, sizeof(BSL_TIME)),
        HITLS_PKI_SUCCESS);
    ASSERT_TRUE((cert->tbs.validTime.flag & BSL_TIME_AFTER_IS_UTC) == 0);
    ASSERT_EQ(BSL_SAL_DateTimeCompare(&cert->tbs.validTime.end, &maxGeneralizedTime, NULL), BSL_TIME_CMP_EQUAL);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_ENCODE_CERT_EXT_TC001(char *path, Hex *expectExt)
{
    TestMemInit();
    BSL_GLOBAL_Init();
    HITLS_X509_Cert *cert = NULL;
    BSL_ASN1_Buffer ext = {0};

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, path, &cert), HITLS_PKI_SUCCESS);
    uint8_t tag = 0xA3;
    ASSERT_EQ(HITLS_X509_EncodeExt(tag, cert->tbs.ext.extList, &ext), HITLS_PKI_SUCCESS);

    ASSERT_EQ(ext.len, expectExt->len);
    if (expectExt->len != 0) {
        ASSERT_EQ(ext.tag, tag);
        ASSERT_COMPARE("extensions", ext.buff, ext.len, expectExt->x, expectExt->len);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_SAL_Free(ext.buff);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_GEN_BUFF_API_TC001(void)
{
    TestMemInit();
    BSL_GLOBAL_Init();

    BSL_Buffer buff = {0};
    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);

    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_UNKNOWN, cert, &buff), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, NULL, &buff), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, NULL), HITLS_X509_ERR_INVALID_PARAM);

    cert->tbs.version = HITLS_X509_VERSION_1;
    cert->tbs.ext.extList->count = 1;
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &buff), HITLS_X509_ERR_CERT_NOT_SIGNED);

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_GEN_FILE_API_TC001(char *destPath)
{
    TestMemInit();

    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_TRUE(cert != NULL);

    ASSERT_EQ(HITLS_X509_CertGenFile(BSL_FORMAT_UNKNOWN, cert, destPath), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertGenFile(BSL_FORMAT_ASN1, NULL, destPath), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertGenFile(BSL_FORMAT_ASN1, cert, NULL), HITLS_X509_ERR_INVALID_PARAM);

EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_SIGN_API_TC001(void)
{
    HITLS_X509_Cert *cert = NULL;
    CRYPT_EAL_PkeyCtx *prvKey = NULL;
    HITLS_X509_SignAlgParam algParam = {0};

    cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);
    prvKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    ASSERT_NE(prvKey, NULL);

    // Test null parameters
    ASSERT_EQ(HITLS_X509_CertSign(BSL_CID_SHA256, NULL, &algParam, cert), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertSign(BSL_CID_SHA256, prvKey, &algParam, NULL), HITLS_X509_ERR_INVALID_PARAM);

EXIT:
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(prvKey);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_FORMAT_CONVERT_FUNC_TC001(char *inCert, int inForm, char *outCert, int outForm)
{
    TestRandInit();
    HITLS_X509_Cert *cert = NULL;
    BSL_Buffer encodeCert = {0};
    BSL_Buffer expectCert = {0};

    ASSERT_EQ(HITLS_X509_CertParseFile(inForm, inCert, &cert), 0);
    ASSERT_EQ(BSL_SAL_ReadFile(outCert, &expectCert.data, &expectCert.dataLen), 0);
    ASSERT_EQ(HITLS_X509_CertGenBuff(outForm, cert, &encodeCert), 0);

    ASSERT_COMPARE("Format convert", expectCert.data, expectCert.dataLen, encodeCert.data, encodeCert.dataLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_SAL_Free(expectCert.data);
    BSL_SAL_Free(encodeCert.data);
}
/* END_CASE */

static int32_t SetCert(HITLS_X509_Cert *raw, HITLS_X509_Cert *new)
{
    int32_t ret = 1;
    ASSERT_EQ(HITLS_X509_CertCtrl(new, HITLS_X509_SET_VERSION, &raw->tbs.version, sizeof(int32_t)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(new, HITLS_X509_SET_SERIALNUM, raw->tbs.serialNum.buff, raw->tbs.serialNum.len), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(new, HITLS_X509_SET_BEFORE_TIME, &raw->tbs.validTime.start, sizeof(BSL_TIME)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(new, HITLS_X509_SET_AFTER_TIME, &raw->tbs.validTime.end, sizeof(BSL_TIME)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(new, HITLS_X509_SET_PUBKEY, raw->tbs.ealPubKey, sizeof(void *)), 0);

    BslList *rawSubject = NULL;
    ASSERT_EQ(HITLS_X509_CertCtrl(raw, HITLS_X509_GET_SUBJECT_DN, &rawSubject, sizeof(BslList *)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(new, HITLS_X509_SET_SUBJECT_DN, rawSubject, sizeof(BslList)), 0);

    BslList *rawIssuer = NULL;
    ASSERT_EQ(HITLS_X509_CertCtrl(raw, HITLS_X509_GET_ISSUER_DN, &rawIssuer, sizeof(BslList *)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(new, HITLS_X509_SET_ISSUER_DN, rawIssuer, sizeof(BslList)), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

    ret = 0;
EXIT:
    return ret;
}

#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_PKI_X509_CRT_GEN) && \
    defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY)
static bool CheckCompositeKemExchange(CRYPT_EAL_PkeyCtx *pub, CRYPT_EAL_PkeyCtx *prv)
{
    bool success = false;
    uint8_t cipher[1952];
    uint8_t secret[32];
    uint8_t recovered[32];
    uint32_t cipherLen = sizeof(cipher);
    uint32_t secretLen = sizeof(secret);
    uint32_t recoveredLen = sizeof(recovered);
    ASSERT_EQ(CRYPT_EAL_PkeyEncaps(pub, cipher, &cipherLen, secret, &secretLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyDecaps(prv, cipher, cipherLen, recovered, &recoveredLen), CRYPT_SUCCESS);
    ASSERT_EQ(secretLen, sizeof(secret));
    ASSERT_EQ(recoveredLen, secretLen);
    ASSERT_COMPARE("shared secret", recovered, recoveredLen, secret, secretLen);
    success = true;
EXIT:
    BSL_SAL_CleanseData(secret, sizeof(secret));
    BSL_SAL_CleanseData(recovered, sizeof(recovered));
    return success;
}

static bool BuildCompositeKemCertChain(HITLS_X509_Cert **certs, HITLS_X509_List **chain)
{
    bool success = false;
    *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_NE(*chain, NULL);
    for (uint32_t i = 0; i < 3; i++) {
        if (certs[i] == NULL) {
            continue;
        }
        int refs = 0;
        ASSERT_EQ(HITLS_X509_CertCtrl(certs[i], HITLS_X509_REF_UP, &refs, sizeof(refs)), 0);
        int32_t ret = BSL_LIST_AddElement(*chain, certs[i], BSL_LIST_POS_END);
        if (ret != 0) {
            HITLS_X509_CertFree(certs[i]);
        }
        ASSERT_EQ(ret, 0);
    }
    success = true;
EXIT:
    return success;
}
#endif

#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY) && \
    defined(HITLS_CRYPTO_KEY_DECODE) && defined(HITLS_PKI_X509_CRT_GEN)
static int32_t ParseCompositeKemSampleCert(const char *sampleDir, const char *name, int format, int provider,
                                       HITLS_X509_Cert **cert)
{
    char path[512];
    int ret = snprintf(path, sizeof(path), "%s/%s.%s", sampleDir, name, format == BSL_FORMAT_ASN1 ? "der" : "pem");
    if (ret < 0 || (uint32_t)ret >= sizeof(path)) {
        return HITLS_X509_ERR_INVALID_PARAM;
    }
    return provider ?
               HITLS_X509_ProviderCertParseFile(NULL, NULL, format == BSL_FORMAT_ASN1 ? "ASN1" : "PEM", path, cert) :
               HITLS_X509_CertParseFile(format, path, cert);
}
#endif

#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY) && \
    defined(HITLS_CRYPTO_KEY_DECODE) && defined(HITLS_PKI_X509_CRT_GEN)
static bool CheckCompositeKemCertSample(const char *keyDir, int type, CRYPT_EAL_PkeyCtx *pub)
{
    bool success = false;
    CRYPT_EAL_PkeyCtx *prv = NULL;
    BSL_Buffer cipherFile = {0};
    BSL_Buffer secretFile = {0};
    char path[512];
    uint8_t recovered[32];
    ASSERT_TRUE(snprintf(path, sizeof(path), "%s/privatekey.der", keyDir) > 0);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, path, NULL, 0, &prv),
              CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetParaId(prv), type);
    ASSERT_TRUE(snprintf(path, sizeof(path), "%s/ciphertext0.bin", keyDir) > 0);
    ASSERT_EQ(BSL_SAL_ReadFile(path, &cipherFile.data, &cipherFile.dataLen), BSL_SUCCESS);
    ASSERT_TRUE(snprintf(path, sizeof(path), "%s/secret0.bin", keyDir) > 0);
    ASSERT_EQ(BSL_SAL_ReadFile(path, &secretFile.data, &secretFile.dataLen), BSL_SUCCESS);
    ASSERT_EQ(secretFile.dataLen, sizeof(recovered));
    uint32_t recoveredLen = sizeof(recovered);
    ASSERT_EQ(CRYPT_EAL_PkeyDecaps(prv, cipherFile.data, cipherFile.dataLen, recovered, &recoveredLen), CRYPT_SUCCESS);
    ASSERT_EQ(recoveredLen, secretFile.dataLen);
    ASSERT_EQ(ConstTimeMemcmp(recovered, secretFile.data, recoveredLen), UINT32_MAX);
    ASSERT_TRUE(CheckCompositeKemExchange(pub, prv));
    success = true;
EXIT:
    CRYPT_EAL_PkeyFreeCtx(prv);
    BSL_SAL_Free(cipherFile.data);
    BSL_SAL_ClearFree(secretFile.data, secretFile.dataLen);
    BSL_SAL_CleanseData(recovered, sizeof(recovered));
    return success;
}
#endif

/**
 * @test SDV_X509_CERT_COMPOSITE_KEM_SAMPLE_TC001
 * @brief Verify saved sample KEM certificate chains and consume the corresponding sample KEM ciphertext.
 * @expect Four signing CA types support direct/intermediate chains; invalid KEM usages fail.
 * @precon Static Composite fixtures are present.
 */
/* BEGIN_CASE */
void SDV_X509_CERT_COMPOSITE_KEM_SAMPLE_TC001(char *certDir, char *keyDir, int type, char *caName, int format, int provider,
                                          int intermediate, int invalidUsage)
{
#if !defined(HITLS_CRYPTO_COMPOSITE_KEM) || !defined(HITLS_PKI_X509_CRT_PARSE) || !defined(HITLS_PKI_X509_VFY) || \
    !defined(HITLS_CRYPTO_KEY_DECODE) || !defined(HITLS_PKI_X509_CRT_GEN)
    (void)certDir;
    (void)keyDir;
    (void)type;
    (void)caName;
    (void)format;
    (void)provider;
    (void)intermediate;
    (void)invalidUsage;
    SKIP_TEST();
#else
#ifndef HITLS_CRYPTO_COMPOSITE_SIGN
    if (strcmp(caName, "composite") == 0) {
        SKIP_TEST();
    }
#endif
    TestMemInit();
    CRYPT_RandRegist(TestSimpleRand);
#ifdef HITLS_CRYPTO_PROVIDER
    CRYPT_RandRegistEx(TestSimpleRandEx);
#endif
    HITLS_X509_Cert *certs[3] = {NULL, NULL, NULL};
    HITLS_X509_Cert *roundtrip = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    BslList *chain = NULL;
    CRYPT_EAL_PkeyCtx *pub = NULL;
    BSL_Buffer encoded = {0};
    BSL_Buffer original = {0};
    char name[128];
    char path[512];
    int64_t verifyTime = 1790812800;
    ASSERT_TRUE(snprintf(name, sizeof(name), invalidUsage ? "leaf-invalid-ku" : "leaf-%s%s", caName,
                         intermediate ? "-intermediate" : "") > 0);
    ASSERT_EQ(ParseCompositeKemSampleCert(certDir, name, format, provider, &certs[0]), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(snprintf(name, sizeof(name), "../ca/%s-root", caName) > 0);
    ASSERT_EQ(ParseCompositeKemSampleCert(certDir, name, format, provider, &certs[2]), HITLS_PKI_SUCCESS);
    if (intermediate) {
        ASSERT_TRUE(snprintf(name, sizeof(name), "../ca/%s-intermediate", caName) > 0);
        ASSERT_EQ(ParseCompositeKemSampleCert(certDir, name, format, provider, &certs[1]), HITLS_PKI_SUCCESS);
    }
    store = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, certs[2], sizeof(HITLS_X509_Cert)),
              HITLS_PKI_SUCCESS);
    ASSERT_TRUE(BuildCompositeKemCertChain(certs, &chain));
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), invalidUsage ? HITLS_X509_ERR_EXT_KU : HITLS_PKI_SUCCESS);
    if (invalidUsage) {
        goto EXIT;
    }
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, certs[0], &encoded), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(
        snprintf(path, sizeof(path), "%s/leaf-%s%s.der", certDir, caName, intermediate ? "-intermediate" : "") > 0);
    ASSERT_EQ(BSL_SAL_ReadFile(path, &original.data, &original.dataLen), BSL_SUCCESS);
    ASSERT_EQ(encoded.dataLen, original.dataLen);
    ASSERT_COMPARE("sample certificate DER roundtrip", encoded.data, encoded.dataLen, original.data, original.dataLen);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &encoded, &roundtrip), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(roundtrip, HITLS_X509_GET_PUBKEY, &pub, sizeof(pub)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetParaId(pub), type);
    ASSERT_TRUE(CheckCompositeKemCertSample(keyDir, type, pub));
EXIT:
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_StoreCtxFree(store);
    for (uint32_t i = 0; i < 3; i++) {
        HITLS_X509_CertFree(certs[i]);
    }
    HITLS_X509_CertFree(roundtrip);
    CRYPT_EAL_PkeyFreeCtx(pub);
    BSL_SAL_FREE(encoded.data);
    BSL_SAL_FREE(original.data);
    CRYPT_RandRegist(NULL);
#ifdef HITLS_CRYPTO_PROVIDER
    CRYPT_RandRegistEx(NULL);
#endif
#endif
}
/* END_CASE */

#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_PKI_X509_CRT_GEN)
static int32_t SetCompositeKemCert(HITLS_X509_Cert *cert, CRYPT_EAL_PkeyCtx *key, bool root, int usage, bool isCa)
{
    int32_t ret = 1;
    int32_t version = HITLS_X509_VERSION_3;
    uint8_t serial = root ? 1 : 2;
    BSL_TIME before = {.year = 2026, .month = 1, .day = 1};
    BSL_TIME after = {.year = 2030, .month = 1, .day = 1};
    BslList *issuer = HITLS_X509_DnListNew();
    BslList *subject = HITLS_X509_DnListNew();
    HITLS_X509_DN rootName = {BSL_CID_AT_COMMONNAME, (uint8_t *)"Composite CA", 12};
    HITLS_X509_DN leafName = {BSL_CID_AT_COMMONNAME, (uint8_t *)"Composite KEM", 13};
    HITLS_X509_ExtKeyUsage ku = {true, (uint32_t)usage};
    HITLS_X509_ExtBCons bc = {true, isCa, -1};
    ASSERT_NE(issuer, NULL);
    ASSERT_NE(subject, NULL);
    ASSERT_EQ(HITLS_X509_AddDnName(issuer, &rootName, 1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_AddDnName(subject, root ? &rootName : &leafName, 1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_VERSION, &version, sizeof(version)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_SERIALNUM, &serial, sizeof(serial)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_BEFORE_TIME, &before, sizeof(before)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_AFTER_TIME, &after, sizeof(after)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_PUBKEY, key, sizeof(void *)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_ISSUER_DN, issuer, sizeof(BslList)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_SUBJECT_DN, subject, sizeof(BslList)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_BCONS, &bc, sizeof(bc)), HITLS_PKI_SUCCESS);
    if (usage >= 0) {
        ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_SET_KUSAGE, &ku, sizeof(ku)), HITLS_PKI_SUCCESS);
    }
    ret = HITLS_PKI_SUCCESS;
EXIT:
    HITLS_X509_DnListFree(issuer);
    HITLS_X509_DnListFree(subject);
    return ret;
}
#endif

#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_PKI_X509_CRT_GEN) && defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY)
static bool CheckCompositeKemCertOid(const BSL_Buffer *leafBuff, int type, int provider)
{
    bool success = false;
    BSL_Buffer invalidBuff = {0};
    HITLS_X509_Cert *invalidLeaf = NULL;
    BslOidString *oid = BSL_OBJ_GetOID(type);
    ASSERT_NE(oid, NULL);
    uint32_t offset = 0;
    while (offset + oid->octetLen <= leafBuff->dataLen &&
           memcmp(leafBuff->data + offset, oid->octs, oid->octetLen) != 0) {
        offset++;
    }
    ASSERT_TRUE(offset + oid->octetLen <= leafBuff->dataLen);
    invalidBuff.data = BSL_SAL_Malloc(leafBuff->dataLen);
    invalidBuff.dataLen = leafBuff->dataLen;
    ASSERT_NE(invalidBuff.data, NULL);
    for (uint32_t i = 0; i < 2; i++) {
        memcpy(invalidBuff.data, leafBuff->data, leafBuff->dataLen);
        invalidBuff.data[offset + oid->octetLen - 1] = i == 0 ? 65 : 127;
        ASSERT_NE(provider ? HITLS_X509_ProviderCertParseBuff(NULL, NULL, "ASN1", &invalidBuff, &invalidLeaf) :
                             HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &invalidBuff, &invalidLeaf),
                  HITLS_PKI_SUCCESS);
        ASSERT_EQ(invalidLeaf, NULL);
    }
    TestErrClear();
    success = true;
EXIT:
    BSL_SAL_Free(invalidBuff.data);
    HITLS_X509_CertFree(invalidLeaf);
    return success;
}
#endif

#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_PKI_X509_CRT_GEN) && defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY)
static bool CheckCompositeKemCertPolicy(CRYPT_EAL_PkeyCtx *pubKey, HITLS_X509_Cert *parsedLeaf,
    HITLS_X509_StoreCtx *store, HITLS_X509_StoreCtx *untrusted, HITLS_X509_List *chain,
    int type, int caId, uint32_t secBits)
{
    bool success = false;
#if defined(HITLS_CRYPTO_MLDSA) || defined(HITLS_CRYPTO_SLH_DSA) || defined(HITLS_CRYPTO_COMPOSITE_SIGN)
    (void)caId;
#endif
    ASSERT_EQ(HITLS_X509_CheckAlg(pubKey, &parsedLeaf->signAlgId), HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH);
    HITLS_X509_Asn1AlgId alg = {.algId = BSL_CID_MLDSA44_RSA2048_PSS_SHA256};
    ASSERT_EQ(HITLS_X509_CheckAlg(pubKey, &alg), HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH);
    alg.algId = type;
    ASSERT_EQ(HITLS_X509_CheckAlg(pubKey, &alg), HITLS_X509_ERR_VFY_GET_SIGNID);
    int32_t verifyRet = HITLS_X509_CheckSignature(pubKey, parsedLeaf->tbs.tbsRawData, parsedLeaf->tbs.tbsRawDataLen,
        &parsedLeaf->signAlgId, &parsedLeaf->signature);
#if defined(HITLS_CRYPTO_MLDSA) || defined(HITLS_CRYPTO_SLH_DSA) || defined(HITLS_CRYPTO_COMPOSITE_SIGN)
    ASSERT_EQ(verifyRet, HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH);
#else
    ASSERT_EQ(verifyRet, caId == CRYPT_PKEY_RSA ? CRYPT_NOT_SUPPORT : CRYPT_EAL_ALG_NOT_SUPPORT);
#endif
    ASSERT_NE(HITLS_X509_CertVerify(untrusted, chain), HITLS_PKI_SUCCESS);
    parsedLeaf->signature.buff[0] ^= 1;
    int32_t tamperedRet = HITLS_X509_CertVerify(store, chain);
    parsedLeaf->signature.buff[0] ^= 1;
    ASSERT_NE(tamperedRet, HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &secBits, sizeof(secBits)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    secBits++;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &secBits, sizeof(secBits)), 0);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_VFY_CHECK_SECBITS);
    success = true;
EXIT:
    return success;
}
#endif

#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_PKI_X509_CRT_GEN) && defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY)
static bool SetCompositeKemCaKey(CRYPT_EAL_PkeyCtx *caKey, int caId, int type)
{
    bool success = false;
    if (caId == CRYPT_PKEY_RSA) {
        uint8_t e[] = {1, 0, 1};
        CRYPT_EAL_PkeyPara para = {.id = CRYPT_PKEY_RSA, .para.rsaPara = {e, sizeof(e), 3072}};
        ASSERT_EQ(CRYPT_EAL_PkeySetPara(caKey, &para), CRYPT_SUCCESS);
    } else {
        int32_t caPara = caId == CRYPT_PKEY_ECDSA ?
            (type == CRYPT_COMPOSITE_MLKEM768_X25519_SHA3_256 ? CRYPT_ECC_NISTP256 : CRYPT_ECC_NISTP521) :
            caId == CRYPT_PKEY_ML_DSA ? CRYPT_MLDSA_TYPE_MLDSA_65 : CRYPT_COMPOSITE_MLDSA44_ED25519_SHA512;
        ASSERT_EQ(CRYPT_EAL_PkeySetParaById(caKey, caPara), CRYPT_SUCCESS);
    }
    success = true;
EXIT:
    return success;
}
#endif

/**
 * @test SDV_X509_CERT_COMPOSITE_KEM_SIGN_REJECT_TC001
 * @brief A Composite KEM key cannot sign a certificate, CSR or CRL.
 * @expect All enabled signing interfaces reject the KEM key.
 */
/* BEGIN_CASE */
void SDV_X509_CERT_COMPOSITE_KEM_SIGN_REJECT_TC001(void)
{
#if !defined(HITLS_CRYPTO_COMPOSITE_KEM) || !defined(HITLS_CRYPTO_X25519) || \
    !defined(HITLS_PKI_X509_CRT_GEN)
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *kemKey = NULL;
    HITLS_X509_Cert *leaf = NULL;
#ifdef HITLS_PKI_X509_CSR_GEN
    HITLS_X509_Csr *csr = NULL;
#endif
#ifdef HITLS_PKI_X509_CRL_GEN
    HITLS_X509_Crl *crl = NULL;
#endif
    int32_t mdId = CRYPT_MD_SHA256;
    TestMemInit();
    TestRandInit();
    kemKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_COMPOSITE);
    leaf = HITLS_X509_CertNew();
    ASSERT_NE(kemKey, NULL);
    ASSERT_NE(leaf, NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(kemKey, CRYPT_COMPOSITE_MLKEM768_X25519_SHA3_256), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(kemKey), CRYPT_SUCCESS);
    ASSERT_EQ(SetCompositeKemCert(leaf, kemKey, false, HITLS_X509_EXT_KU_KEY_ENCIPHERMENT, false), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertSign(mdId, kemKey, NULL, leaf), HITLS_X509_ERR_CERT_SIGN_ALG);
    TestErrClear();
#ifdef HITLS_PKI_X509_CSR_GEN
    csr = HITLS_X509_CsrNew();
    ASSERT_NE(csr, NULL);
    ASSERT_EQ(HITLS_X509_CsrCtrl(csr, HITLS_X509_SET_PUBKEY, kemKey, sizeof(void *)), HITLS_PKI_SUCCESS);
    HITLS_X509_DN csrName = {BSL_CID_AT_COMMONNAME, (uint8_t *)"Composite KEM", 13};
    ASSERT_EQ(HITLS_X509_CsrCtrl(csr, HITLS_X509_ADD_SUBJECT_NAME, &csrName, 1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CsrSign(mdId, kemKey, NULL, csr), HITLS_X509_ERR_CERT_SIGN_ALG);
    TestErrClear();
#endif
#ifdef HITLS_PKI_X509_CRL_GEN
    crl = HITLS_X509_CrlNew();
    ASSERT_NE(crl, NULL);
    ASSERT_EQ(HITLS_X509_CrlCtrl(crl, HITLS_X509_SET_ISSUER_DN, leaf->tbs.issuerName, sizeof(BslList)),
              HITLS_PKI_SUCCESS);
    BSL_TIME update = {.year = 2026, .month = 1, .day = 1};
    ASSERT_EQ(HITLS_X509_CrlCtrl(crl, HITLS_X509_SET_BEFORE_TIME, &update, sizeof(update)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CrlSign(mdId, kemKey, NULL, crl), HITLS_X509_ERR_CERT_SIGN_ALG);
    TestErrClear();
#endif
EXIT:
#ifdef HITLS_PKI_X509_CSR_GEN
    HITLS_X509_CsrFree(csr);
#endif
#ifdef HITLS_PKI_X509_CRL_GEN
    HITLS_X509_CrlFree(crl);
#endif
    HITLS_X509_CertFree(leaf);
    CRYPT_EAL_PkeyFreeCtx(kemKey);
    TestRandDeInit();
#endif
}
/* END_CASE */

#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_PKI_X509_CRT_GEN) && \
    defined(HITLS_PKI_X509_CRT_PARSE) && defined(HITLS_PKI_X509_VFY)
static bool ParseCompositeKemGeneratedCert(HITLS_X509_Cert *cert, int format, int provider, int type,
    HITLS_X509_Cert **parsed)
{
    bool success = false;
    BSL_Buffer encoded = {0};
    ASSERT_EQ(HITLS_X509_CertGenBuff(format, cert, &encoded), HITLS_PKI_SUCCESS);
    ASSERT_EQ(provider ? HITLS_X509_ProviderCertParseBuff(NULL, NULL,
        format == BSL_FORMAT_PEM ? "PEM" : "ASN1", &encoded, parsed) :
        HITLS_X509_CertParseBuff(format, &encoded, parsed), HITLS_PKI_SUCCESS);
    if (type != 0 && format == BSL_FORMAT_ASN1) {
        ASSERT_TRUE(CheckCompositeKemCertOid(&encoded, type, provider));
    }
    success = true;
EXIT:
    BSL_SAL_Free(encoded.data);
    return success;
}

static bool CreateCompositeKemIntermediate(CRYPT_EAL_PkeyCtx *caKey, HITLS_X509_Cert *leaf, int mdId, int format,
    CRYPT_EAL_PkeyCtx **midKey, HITLS_X509_Cert **parsedMid)
{
    bool success = false;
    HITLS_X509_Cert *mid = NULL;
    BslList *midName = NULL;
    *midKey = CRYPT_EAL_PkeyDupCtx(caKey);
    mid = HITLS_X509_CertNew();
    midName = HITLS_X509_DnListNew();
    ASSERT_NE(*midKey, NULL);
    ASSERT_NE(mid, NULL);
    ASSERT_NE(midName, NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(*midKey), CRYPT_SUCCESS);
    ASSERT_EQ(SetCompositeKemCert(mid, *midKey, true, HITLS_X509_EXT_KU_KEY_CERT_SIGN, true), 0);
    HITLS_X509_DN name = {BSL_CID_AT_COMMONNAME, (uint8_t *)"Composite Intermediate", 22};
    ASSERT_EQ(HITLS_X509_AddDnName(midName, &name, 1), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(mid, HITLS_X509_SET_SUBJECT_DN, midName, sizeof(BslList)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(leaf, HITLS_X509_SET_ISSUER_DN, midName, sizeof(BslList)), 0);
    ASSERT_EQ(HITLS_X509_CertSign(mdId, caKey, NULL, mid), 0);
    ASSERT_TRUE(ParseCompositeKemGeneratedCert(mid, format, 0, 0, parsedMid));
    success = true;
EXIT:
    HITLS_X509_DnListFree(midName);
    HITLS_X509_CertFree(mid);
    return success;
}
#endif

/**
 * @test SDV_X509_CERT_COMPOSITE_KEM_TC001
 * @brief Sign and parse a new Composite KEM certificate, verify its trust chain and perform KEM.
 * @expect Valid certificates complete KEM; invalid usages, signatures, trust and security thresholds fail.
 * @precon Composite KEM, X25519 and X.509 generation, parsing and verification are enabled.
 */
/* BEGIN_CASE */
void SDV_X509_CERT_COMPOSITE_KEM_TC001(int type, int caId, int format, int usage, int isCa, int provider,
                                       int intermediate)
{
#if !defined(HITLS_CRYPTO_COMPOSITE_KEM) || \
    !defined(HITLS_PKI_X509_CRT_GEN) || !defined(HITLS_PKI_X509_CRT_PARSE) || !defined(HITLS_PKI_X509_VFY)
    SKIP_TEST();
#else
#ifndef HITLS_CRYPTO_RSA
    if (caId == CRYPT_PKEY_RSA) {
        SKIP_TEST();
    }
#endif
#ifndef HITLS_CRYPTO_ECDSA
    if (caId == CRYPT_PKEY_ECDSA) {
        SKIP_TEST();
    }
#endif
#ifndef HITLS_CRYPTO_MLDSA
    if (caId == CRYPT_PKEY_ML_DSA) {
        SKIP_TEST();
    }
#endif
#ifndef HITLS_CRYPTO_COMPOSITE_SIGN
    if (caId == CRYPT_PKEY_COMPOSITE) {
        SKIP_TEST();
    }
#endif
    CRYPT_EAL_PkeyCtx *caKey = NULL;
    CRYPT_EAL_PkeyCtx *kemKey = NULL;
    CRYPT_EAL_PkeyCtx *pubKey = NULL;
    CRYPT_EAL_PkeyCtx *midKey = NULL;
    HITLS_X509_Cert *ca = NULL;
    HITLS_X509_Cert *leaf = NULL;
    HITLS_X509_Cert *parsedCa = NULL;
    HITLS_X509_Cert *parsedLeaf = NULL;
    HITLS_X509_Cert *parsedMid = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_StoreCtx *untrusted = NULL;
    HITLS_X509_List *chain = NULL;
    int32_t paraId = type;
    uint32_t secBits = type == CRYPT_COMPOSITE_MLKEM768_RSA2048_SHA3_256 ? 112 :
        type == CRYPT_COMPOSITE_MLKEM1024_ECDH_P521_SHA3_256 ? 256 :
        (type == CRYPT_COMPOSITE_MLKEM768_ECDH_P384_SHA3_256 ||
         type == CRYPT_COMPOSITE_MLKEM1024_ECDH_P384_SHA3_256 ||
         type == CRYPT_COMPOSITE_MLKEM1024_ECDH_BRAINPOOLP384R1_SHA3_256) ? 192 : 128;
    int32_t mdId = caId == CRYPT_PKEY_COMPOSITE || type != CRYPT_COMPOSITE_MLKEM768_X25519_SHA3_256 ?
        CRYPT_MD_SHA512 : CRYPT_MD_SHA256;
    int64_t verifyTime = 1790000000;
    TestMemInit();
    TestRandInit();
    caKey = CRYPT_EAL_PkeyNewCtx(caId);
    kemKey = provider ?
        CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_COMPOSITE, CRYPT_EAL_PKEY_KEM_OPERATE, NULL) :
        CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_COMPOSITE);
    ASSERT_NE(caKey, NULL);
    ASSERT_NE(kemKey, NULL);
    ASSERT_TRUE(SetCompositeKemCaKey(caKey, caId, type));
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(kemKey, paraId), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(kemKey), CRYPT_SUCCESS);
    ca = HITLS_X509_CertNew();
    leaf = HITLS_X509_CertNew();
    ASSERT_NE(ca, NULL);
    ASSERT_NE(leaf, NULL);
    ASSERT_EQ(SetCompositeKemCert(ca, caKey, true, HITLS_X509_EXT_KU_KEY_CERT_SIGN, true), HITLS_PKI_SUCCESS);
    ASSERT_EQ(SetCompositeKemCert(leaf, kemKey, false,
        usage == 0 ? HITLS_X509_EXT_KU_KEY_ENCIPHERMENT : usage, isCa != 0), HITLS_PKI_SUCCESS);
    if (usage == 0) {
        HITLS_X509_ExtKeyUsage ku = {true, 0};
        ASSERT_EQ(HITLS_X509_CertCtrl(leaf, HITLS_X509_EXT_SET_KUSAGE, &ku, sizeof(ku)), HITLS_X509_ERR_EXT_KU);
        goto EXIT;
    }
    ASSERT_EQ(HITLS_X509_CertSign(mdId, caKey, NULL, ca), HITLS_PKI_SUCCESS);
    if (intermediate) {
        ASSERT_TRUE(CreateCompositeKemIntermediate(caKey, leaf, mdId, format, &midKey, &parsedMid));
    }
    ASSERT_EQ(HITLS_X509_CertSign(mdId, intermediate ? midKey : caKey, NULL, leaf), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(ParseCompositeKemGeneratedCert(ca, format, 0, 0, &parsedCa));
    ASSERT_TRUE(ParseCompositeKemGeneratedCert(leaf, format, provider, type, &parsedLeaf));
    store = HITLS_X509_StoreCtxNew();
    untrusted = HITLS_X509_StoreCtxNew();
    ASSERT_NE(store, NULL);
    ASSERT_NE(untrusted, NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, parsedCa,
        sizeof(HITLS_X509_Cert)), HITLS_PKI_SUCCESS);
    if (intermediate) {
        HITLS_X509_Cert *certs[] = {parsedLeaf, parsedMid, parsedCa};
        ASSERT_TRUE(BuildCompositeKemCertChain(certs, &chain));
    } else {
        ASSERT_EQ(HITLS_X509_CertChainBuild(store, true, parsedLeaf, &chain), HITLS_PKI_SUCCESS);
    }
    ASSERT_EQ(BSL_LIST_COUNT(chain), intermediate ? 3 : 2);
    if (usage >= 0 && usage != HITLS_X509_EXT_KU_KEY_ENCIPHERMENT) {
        ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_EXT_KU);
        goto EXIT;
    }
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    int64_t badTime[] = {1700000000, 2000000000};
    for (uint32_t i = 0; i < 2; i++) {
        ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &badTime[i], sizeof(int64_t)), 0);
        ASSERT_NE(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    }
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(parsedLeaf, HITLS_X509_GET_PUBKEY, &pubKey, sizeof(pubKey)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetSecurityBits(pubKey), secBits);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pubKey, CRYPT_CTRL_GET_PARAID, &paraId, sizeof(paraId)), CRYPT_SUCCESS);
    ASSERT_EQ(paraId, type);
    ASSERT_TRUE(CheckCompositeKemExchange(pubKey, kemKey));
    ASSERT_TRUE(CheckCompositeKemCertPolicy(pubKey, parsedLeaf, store, untrusted, chain, type, caId, secBits));

EXIT:
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_StoreCtxFree(untrusted);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(parsedCa);
    HITLS_X509_CertFree(parsedLeaf);
    HITLS_X509_CertFree(parsedMid);
    CRYPT_EAL_PkeyFreeCtx(caKey);
    CRYPT_EAL_PkeyFreeCtx(kemKey);
    CRYPT_EAL_PkeyFreeCtx(pubKey);
    CRYPT_EAL_PkeyFreeCtx(midKey);
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_SETANDGEN_TC001(char *derCertPath, char *privPath, int keyType, int pkeyId, int pad, int mdId,
    int mgfId, int saltLen)
{
    HITLS_X509_Cert *raw = NULL;
    HITLS_X509_Cert *new = NULL;
    HITLS_X509_Cert *parse = NULL;
    CRYPT_EAL_PkeyCtx *privKey = NULL;
    BSL_Buffer encodeRaw = {0};
    BSL_Buffer encodeNew = {0};
    BslList *tmp = NULL;
    HITLS_X509_SignAlgParam algParam = {0};
    HITLS_X509_SignAlgParam *algParamPtr = NULL;
    memset(&algParam, 0, sizeof(HITLS_X509_SignAlgParam));
    if (pad == 0) {
        algParamPtr = NULL;
    } else if (pad == CRYPT_EMSA_PSS) {
        algParam.algId = BSL_CID_RSASSAPSS;
        algParam.rsaPss.mdId = mdId;
        algParam.rsaPss.mgfId = mgfId;
        algParam.rsaPss.saltLen = saltLen;
        algParamPtr = &algParam;
    }

    TestMemInit();
    TestRandInit();
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, keyType, privPath, NULL, 0, &privKey), 0);
    ASSERT_EQ(BSL_SAL_ReadFile(derCertPath, &encodeRaw.data, &encodeRaw.dataLen), 0);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &encodeRaw, &raw), 0);

    // generate new cert
    new = HITLS_X509_CertNew();
    ASSERT_TRUE(new != NULL);
    ASSERT_EQ(SetCert(raw, new), 0);
    // Skip extension settings, directly use the extensions from raw certificate
    tmp = new->tbs.ext.extList;
    new->tbs.ext.extList = raw->tbs.ext.extList;

    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, algParamPtr, new), 0);
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, new, &encodeNew), 0);
    if (pkeyId == CRYPT_PKEY_RSA && pad == CRYPT_EMSA_PKCSV15) {
        ASSERT_COMPARE("Gen cert", encodeNew.data, encodeNew.dataLen, encodeRaw.data, encodeRaw.dataLen);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(raw);
    BSL_SAL_Free(encodeRaw.data);
    if (tmp != NULL) {
        new->tbs.ext.extList = tmp;
    }
    HITLS_X509_CertFree(new);
    HITLS_X509_CertFree(parse);
    CRYPT_EAL_PkeyFreeCtx(privKey);
    BSL_SAL_Free(encodeNew.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_GEN_PROCESS_TC001(char *derCertPath, char *privPath, int keyType, int mdId)
{
    HITLS_X509_Cert *cert = NULL;
    CRYPT_EAL_PkeyCtx *privKey = NULL;
    int32_t ver = 0;
    BSL_Buffer encodeCert = {0};

    TestMemInit();
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, keyType, privPath, NULL, 0, &privKey), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, derCertPath, &cert), HITLS_PKI_SUCCESS);

    /* Cannot repeat parse */
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, derCertPath, &cert), HITLS_X509_ERR_INVALID_PARAM);

    /* Sign with invalid parameters */
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, NULL), HITLS_X509_ERR_INVALID_PARAM);

    /* Cannot sign after parsing */
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, cert), HITLS_X509_ERR_SIGN_AFTER_PARSE);

    /* Cannot set after parsing */
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_VERSION, &ver, sizeof(int32_t)), HITLS_X509_ERR_SET_AFTER_PARSE);

    /* Generate cert after parsing is allowed. */
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &encodeCert), 0);
    BSL_SAL_Free(encodeCert.data);
    encodeCert.data = NULL;
    encodeCert.dataLen = 0;
    /* Repeat generate is allowed. */
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &encodeCert), 0);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(privKey);
    HITLS_X509_CertFree(cert);
    BSL_SAL_Free(encodeCert.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_GEN_PROCESS_TC002(char *csrPath, char *privPath, int keyType, int mdId, Hex *serial)
{
    HITLS_X509_Csr *csr = NULL;
    HITLS_X509_Cert *cert = NULL;
    CRYPT_EAL_PkeyCtx *privKey = NULL;
    CRYPT_EAL_PkeyCtx *pubKey = NULL;
    uint8_t md[64] = {0}; // 64 : max md len
    uint32_t mdLen = 64;  // 64 : max md len
    BslList *tmp = NULL;
    BSL_TIME beforeTime = {2024, 8, 22, 1, 1, 0, 1, 0};
    BSL_TIME afterTime = {2050, 8, 22, 1, 1, 0, 1, 0};
    BSL_Buffer encodeCert = {0};

    TestMemInit();
    TestRandInit();
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, keyType, privPath, NULL, 0, &privKey), 0);
    ASSERT_EQ(HITLS_X509_CsrParseFile(BSL_FORMAT_ASN1, csrPath, &csr), HITLS_PKI_SUCCESS);

    cert = HITLS_X509_CertNew();
    ASSERT_TRUE(cert != NULL);

    /* Cannot parse after new */
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &encodeCert, &cert), HITLS_X509_ERR_INVALID_PARAM);

    /* Cannot digest before signing */
    ASSERT_EQ(HITLS_X509_CertDigest(cert, mdId, md, &mdLen), HITLS_X509_ERR_CERT_NOT_SIGNED);

    /* Cannot generate before signing */
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &encodeCert), HITLS_X509_ERR_CERT_NOT_SIGNED);

    /* Invalid parameters */
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, NULL), HITLS_X509_ERR_INVALID_PARAM);

    /* Cannot sign before setting serial number */
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, cert), HITLS_X509_ERR_CERT_INVALID_SERIAL_NUM);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_SERIALNUM, serial->x, serial->len), 0);

    /* Cannot sign before setting issuer and subject */
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, cert), HITLS_X509_ERR_CERT_INVALID_DN);

    ASSERT_EQ(HITLS_X509_CsrCtrl(csr, HITLS_X509_GET_SUBJECT_DN, &tmp, sizeof(BslList *)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_SUBJECT_DN, tmp, sizeof(BslList)), 0);
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, cert), HITLS_X509_ERR_CERT_INVALID_DN);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_ISSUER_DN, tmp, sizeof(BslList)), 0);

    /* Cannot sign before setting after time and before time */
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, cert), HITLS_X509_ERR_CERT_INVALID_TIME);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_BEFORE_TIME, &beforeTime, sizeof(BSL_TIME)), 0);
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, cert), HITLS_X509_ERR_CERT_INVALID_TIME);

    /* Before time is later than after time */
    afterTime.year = beforeTime.year - 1;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_AFTER_TIME, &afterTime, sizeof(BSL_TIME)), 0);
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, cert), HITLS_X509_ERR_CERT_START_TIME_LATER);
    afterTime.year = beforeTime.year + 1;
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_AFTER_TIME, &afterTime, sizeof(BSL_TIME)), 0);

    /* Cannot sign before setting public key */
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, cert), HITLS_X509_ERR_CERT_INVALID_PUBKEY);

    /* Set public key */
    ASSERT_EQ(HITLS_X509_CsrCtrl(csr, HITLS_X509_GET_PUBKEY, &pubKey, 0), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_PUBKEY, pubKey, 0), 0);

    /* Cannot generate before signing */
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &encodeCert), HITLS_X509_ERR_CERT_NOT_SIGNED);

    /* Repeat sign is not allowed. */
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, cert), 0);
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, cert), HITLS_X509_ERR_SIGN_REPEAT);

    /* Cannot parse after signing */
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &encodeCert, &cert), HITLS_X509_ERR_INVALID_PARAM);

    /* Repeat digest is allowed. */
    ASSERT_EQ(HITLS_X509_CertDigest(cert, mdId, md, &mdLen), 0);
    ASSERT_EQ(HITLS_X509_CertDigest(cert, mdId, md, &mdLen), 0);

    /* Repeat generate is allowed. */
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &encodeCert), 0);
    BSL_SAL_Free(encodeCert.data);
    encodeCert.data = NULL;
    encodeCert.dataLen = 0;
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &encodeCert), 0);

    /* Sign after generating is not allowed. */
    ASSERT_EQ(HITLS_X509_CertSign(mdId, privKey, NULL, cert), HITLS_X509_ERR_SIGN_REPEAT);

    /* Cannot parse after generating */
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &encodeCert, &cert), HITLS_X509_ERR_INVALID_PARAM);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(privKey);
    CRYPT_EAL_PkeyFreeCtx(pubKey);
    HITLS_X509_CsrFree(csr);
    HITLS_X509_CertFree(cert);
    BSL_SAL_Free(encodeCert.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_DIGEST_API_TC001(char *inCert, int inForm, int mdId)
{
    TestRandInit();
    HITLS_X509_Cert *cert = NULL;
    uint8_t md[64] = {0}; // 64 : max md len
    uint32_t mdLen = 64;  // 64 : max md len

    ASSERT_EQ(HITLS_X509_CertParseFile(inForm, inCert, &cert), 0);

    /* Invalid parameters */
    ASSERT_EQ(HITLS_X509_CertDigest(NULL, mdId, md, &mdLen), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertDigest(cert, mdId, NULL, &mdLen), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_CertDigest(cert, mdId, md, NULL), HITLS_X509_ERR_INVALID_PARAM);

EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_DIGEST_FUNC_TC001(char *inCert, int inForm, int mdId, Hex *expect)
{
    TestRandInit();
    BSL_Buffer encodeRaw = {0};
    BSL_Buffer encodeNew = {0};
    HITLS_X509_Cert *cert = NULL;
    uint8_t md[64] = {0}; // 64 : max md len
    uint32_t mdLen = 64;  // 64 : max md len

    ASSERT_EQ(BSL_SAL_ReadFile(inCert, &encodeRaw.data, &encodeRaw.dataLen), 0);
    ASSERT_EQ(HITLS_X509_CertParseBuff(inForm, &encodeRaw, &cert), 0);

    ASSERT_EQ(HITLS_X509_CertDigest(cert, mdId, md, &mdLen), 0);
    ASSERT_COMPARE("cert digest", expect->x, expect->len, md, mdLen);

    ASSERT_EQ(HITLS_X509_CertGenBuff(inForm, cert, &encodeNew), 0);
    ASSERT_COMPARE("digest then gen", encodeRaw.data, encodeRaw.dataLen, encodeNew.data, encodeNew.dataLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
    BSL_SAL_Free(encodeRaw.data);
    BSL_SAL_Free(encodeNew.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_PUBKEY_NAME_DIGEST_FUNC_TC001(char *inCert, int inForm, int mdId, Hex *expectPubkey,
    Hex *expectName)
{
    TestRandInit();
    HITLS_X509_Cert *cert = NULL;
    BslList *subjectName = NULL;
    uint8_t md[64] = {0}; // 64 : max md len
    uint32_t mdLen = sizeof(md);

    ASSERT_EQ(HITLS_X509_CertParseFile(inForm, inCert, &cert), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_SUBJECT_DN, &subjectName, sizeof(BslList *)), 0);

    ASSERT_EQ(HITLS_X509_PubkeyDigest(NULL, mdId, md, &mdLen), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_PubkeyDigest(cert, mdId, NULL, &mdLen), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_PubkeyDigest(cert, mdId, md, NULL), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_NameDigest(NULL, mdId, md, &mdLen), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_NameDigest(subjectName, mdId, NULL, &mdLen), HITLS_X509_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_X509_NameDigest(subjectName, mdId, md, NULL), HITLS_X509_ERR_INVALID_PARAM);
    TestErrClear();

    mdLen = sizeof(md);
    ASSERT_EQ(HITLS_X509_PubkeyDigest(cert, mdId, md, &mdLen), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("pubkey digest", expectPubkey->x, expectPubkey->len, md, mdLen);

    mdLen = sizeof(md);
    ASSERT_EQ(HITLS_X509_NameDigest(subjectName, mdId, md, &mdLen), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("name digest", expectName->x, expectName->len, md, mdLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_NAME_DIGEST_EMPTY_LIST_FUNC_TC001(int mdId, Hex *expectName)
{
    TestRandInit();
    BslList *emptyName = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    uint8_t md[64] = {0}; // 64 : max md len
    uint32_t mdLen = sizeof(md);

    ASSERT_TRUE(emptyName != NULL);

    ASSERT_EQ(HITLS_X509_NameDigest(emptyName, mdId, md, &mdLen), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("empty name digest", expectName->x, expectName->len, md, mdLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_LIST_FREE(emptyName, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeNameNode);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_SET_CSR_EXT_FUNC_TC001(int inForm, char *inCsr, int ret, Hex *expect)
{
    TestRandInit();

    BSL_ASN1_Buffer encodeExt = {0};
    HITLS_X509_Csr *csr = NULL;
    HITLS_X509_Cert *cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);

    ASSERT_EQ(HITLS_X509_CsrParseFile(inForm, inCsr, &csr), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_CSR_EXT, csr, 0), ret);
    TestErrClear();
    ASSERT_EQ(HITLS_X509_EncodeExt(0, cert->tbs.ext.extList, &encodeExt), 0);
    if (expect->len != 0) {
        ASSERT_TRUE((cert->tbs.ext.flag & HITLS_X509_EXT_FLAG_PARSE) == 0);
        ASSERT_TRUE((cert->tbs.ext.flag & HITLS_X509_EXT_FLAG_GEN) != 0);
        ASSERT_COMPARE("Csr ext", encodeExt.buff, encodeExt.len, expect->x, expect->len);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
    HITLS_X509_CsrFree(csr);
    BSL_SAL_Free(encodeExt.buff);
}
/* END_CASE */

static int32_t STUB_HITLS_X509_ParseCertTbs(BSL_ASN1_Buffer *asnArr, HITLS_X509_Cert *cert)
{
    (void)asnArr;
    (void)cert;
    return BSL_MALLOC_FAIL;
}

/* BEGIN_CASE */
void SDV_X509_CERT_INVALIED_TEST_TC001(int format, char *path)
{
    TestMemInit();
    STUB_REPLACE(HITLS_X509_ParseCertTbs, STUB_HITLS_X509_ParseCertTbs);
    HITLS_X509_Cert *cert = NULL;
    ASSERT_NE(HITLS_X509_CertParseFile(format, path, &cert), HITLS_PKI_SUCCESS);
EXIT:
    STUB_RESTORE(HITLS_X509_ParseCertTbs);
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_GET_BCONS_TEST_TC001(int format, char *path, int critical, int isCa, int pathLen)
{
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(format, path, &cert), HITLS_PKI_SUCCESS);
    HITLS_X509_ExtBCons bc = {0};
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_BCONS, &bc, sizeof(HITLS_X509_ExtBCons)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(bc.isCa, isCa);
    ASSERT_EQ(bc.maxPathLen, pathLen);
    ASSERT_EQ(bc.critical, critical);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_X509_CERT_GET_BCONS_TEST_TC002(int format, char *path)
{
    TestMemInit();
    HITLS_X509_Cert *cert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(format, path, &cert), HITLS_PKI_SUCCESS);
    HITLS_X509_ExtBCons bc = {0};
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_BCONS, &bc, sizeof(HITLS_X509_ExtBCons)),
        HITLS_X509_ERR_EXT_NO_BCONS);
EXIT:
    HITLS_X509_CertFree(cert);
}
/* END_CASE */

/**
 * @test SDV_X509_CERT_PARSE_STUB_TC001
 * title 1. Test the cert parse with stub malloc fail (adaptive)
 *
 */
/* BEGIN_CASE */
void SDV_X509_CERT_PARSE_STUB_TC001(int format, char *path)
{
#if !defined(HITLS_PKI_X509_CRT_PARSE) || !defined(HITLS_CRYPTO_PROVIDER)
    (void)format;
    (void)path;
    SKIP_TEST();
#else
    TestMemInit();
    int32_t ret;
    HITLS_X509_Cert *cert = NULL;
    uint32_t totalMallocCount = 0;

    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);

    /* Phase 1: Probe - count malloc calls during successful execution */
    STUB_EnableMallocFail(false);
    STUB_ResetMallocCount();
    ASSERT_EQ(HITLS_X509_CertParseFile(format, path, &cert), HITLS_PKI_SUCCESS);
    totalMallocCount = STUB_GetMallocCallCount();
    HITLS_X509_CertFree(cert);
    cert = NULL;

    /* Phase 2: Test - iteratively fail each malloc */
    STUB_EnableMallocFail(true);
    for (uint32_t i = 0; i < totalMallocCount; i++) {
        STUB_ResetMallocCount();
        STUB_SetMallocFailIndex(i);
        TestErrClear();
        ret = HITLS_X509_CertParseFile(format, path, &cert);
        if (ret == HITLS_PKI_SUCCESS) {
            HITLS_X509_CertFree(cert);
            cert = NULL;
            ASSERT_TRUE(TestIsErrStackEmpty());
        }
    }

EXIT:
    HITLS_X509_CertFree(cert);
    STUB_RESTORE(BSL_SAL_Malloc);
#endif
}
/* END_CASE */

/**
 * @test   SDV_X509_CERT_SET_SERIAL_REPLACE_MEM_TC001
 * @title  Replace a generated certificate serial number without leaking the old buffer.
 * @brief  Set serial number twice on the same generated certificate and release the certificate,
 *         verifying that the second serial is effective and all SAL allocations are freed.
 * @expect The second serial number is returned and allocation/free counts are balanced.
 */
/* BEGIN_CASE */
void SDV_X509_CERT_SET_SERIAL_REPLACE_MEM_TC001(void)
{
    HITLS_X509_Cert *cert = NULL;
    uint8_t serial1[] = {0x01, 0x02, 0x03, 0x04};
    uint8_t serial2[] = {0x11, 0x22, 0x33, 0x44, 0x55};
    BSL_Buffer getSerial = {0};

    TestMemInit();
    ASSERT_EQ(CertSerialMemTrackStart(), BSL_SUCCESS);

    cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_SERIALNUM, serial1, sizeof(serial1)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_SERIALNUM, serial2, sizeof(serial2)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_SERIALNUM, &getSerial, sizeof(BSL_Buffer)), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("cert serial", getSerial.data, getSerial.dataLen, serial2, sizeof(serial2));

    HITLS_X509_CertFree(cert);
    cert = NULL;
    ASSERT_EQ(g_certSerialMemAllocCount, g_certSerialMemFreeCount);
    CertSerialMemTrackStop();
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_X509_CertFree(cert);
    CertSerialMemTrackStop();
}
/* END_CASE */

/* TC: ParseAccessDesc must reject an AccessDescription that carries an accessMethod OID
 * but no accessLocation GeneralName (RFC 5280 4.2.2.1 requires it), instead of reading past
 * the SEQUENCE content. */
/* BEGIN_CASE */
void SDV_X509_CERT_EXT_AIA_MALFORMED_TC001(void)
{
#ifdef HITLS_PKI_X509
    /* AuthorityInfoAccessSyntax ::= SEQUENCE { AccessDescription } with
     * AccessDescription ::= SEQUENCE { accessMethod OBJECT IDENTIFIER } only. */
    uint8_t malformedDer[] = {
        0x30, 0x07, /* SEQUENCE (AIA) len 7 */
        0x30, 0x05, /* SEQUENCE (AccessDescription) len 5 */
        0x06, 0x03, 0x2a, 0x03, 0x04 /* OBJECT IDENTIFIER 1.2.3.4 */
    };

    HITLS_X509_ExtEntry extEntry;
    memset(&extEntry, 0, sizeof(extEntry));
    extEntry.extnValue.buff = malformedDer;
    extEntry.extnValue.len = sizeof(malformedDer);

    HITLS_X509_ExtAia aia = {0};
    ASSERT_EQ(HITLS_X509_ParseAia(&extEntry, &aia), HITLS_X509_ERR_PARSE_NO_ENOUGH);
    ASSERT_TRUE(aia.descriptions == NULL);

    /* Sanity: a well-formed AccessDescription (OID + [6] IA5String URI) still parses. */
    uint8_t validDer[] = {
        0x30, 0x0a, /* SEQUENCE (AIA) len 10 */
        0x30, 0x08, /* SEQUENCE (AccessDescription) len 8 */
        0x06, 0x03, 0x2a, 0x03, 0x04, /* OBJECT IDENTIFIER 1.2.3.4 */
        0x86, 0x01, 0x61 /* GeneralName [6] IA5String "a" */
    };
    extEntry.extnValue.buff = validDer;
    extEntry.extnValue.len = sizeof(validDer);
    HITLS_X509_ExtAia okAia = {0};
    ASSERT_EQ(HITLS_X509_ParseAia(&extEntry, &okAia), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(okAia.descriptions != NULL);
    ASSERT_EQ(BSL_LIST_COUNT(okAia.descriptions), 1);
    HITLS_X509_ClearAia(&okAia);
EXIT:
    HITLS_X509_ClearAia(&aia);
#endif
}
/* END_CASE */

/* TC: ParseTlsFeatureItem must reject a TLS Feature value that does not fit in int32.
 * A positive INTEGER >= 2^31 is DER-encoded with a leading 0x00 pad, which
 * BSL_ASN1_DecodeInteger strips first; the resulting 4-byte content then has its top bit
 * set and would otherwise decode to a negative int32. */
/* BEGIN_CASE */
void SDV_X509_CERT_EXT_TLSFEATURE_BIGINT_TC001(void)
{
#ifdef HITLS_PKI_X509
    /* RFC 7633 id-pe-tlsfeature = 1.3.6.1.5.5.7.1.24 must resolve to the TLS Feature CID. */
    uint8_t tlsFeatureOid[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18};
    ASSERT_EQ(BSL_OBJ_GetCidFromOidBuff(tlsFeatureOid, sizeof(tlsFeatureOid)), BSL_CID_CE_TLSFEATURE);

    /* Positive 0x80000000 (needs 5 content bytes with a 0x00 pad). */
    uint8_t big[] = {0x30, 0x07, 0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00};
    HITLS_X509_ExtEntry extEntry;
    memset(&extEntry, 0, sizeof(extEntry));
    extEntry.extnValue.buff = big;
    extEntry.extnValue.len = sizeof(big);
    HITLS_X509_ExtTlsFeature tf = {0};
    ASSERT_EQ(HITLS_X509_ParseTlsFeature(&extEntry, &tf), HITLS_X509_ERR_EXT_TLSFEATURE_ELE);
    ASSERT_TRUE(tf.features == NULL);

    /* A 4-byte positive value (top bit clear) decodes correctly. */
    uint8_t m4[] = {0x30, 0x06, 0x02, 0x04, 0x12, 0x34, 0x56, 0x78};
    extEntry.extnValue.buff = m4;
    extEntry.extnValue.len = sizeof(m4);
    ASSERT_EQ(HITLS_X509_ParseTlsFeature(&extEntry, &tf), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(tf.features != NULL);
    ASSERT_EQ(BSL_LIST_COUNT(tf.features), 1);
    int32_t *got = (int32_t *)BSL_LIST_GetIndexNode(0, tf.features);
    ASSERT_TRUE(got != NULL);
    ASSERT_EQ(*got, 0x12345678);
EXIT:
    HITLS_X509_ClearTlsFeature(&tf);
#endif
}
/* END_CASE */

/**
 * @brief Check the extension count boundary for the common extension parser.
 * @precon The corresponding X.509 parsing features are enabled.
 * @expect Lists within the limit succeed; excess and duplicate extensions fail.
 */
/* BEGIN_CASE */
void SDV_X509_EXT_PARSE_COUNT_TC001(int count, int duplicate, int expected)
{
#if defined(HITLS_PKI_X509_CRT_PARSE) || defined(HITLS_PKI_X509_CSR)
    uint8_t encoded[4 + 201 * 10] = {0x30, 0x82};
    HITLS_X509_Ext *ext = NULL;
    TestMemInit();
    ASSERT_TRUE(count >= 200 && count <= 201);
    uint32_t contentLen = (uint32_t)count * 10;
    encoded[2] = (uint8_t)(contentLen >> 8);
    encoded[3] = (uint8_t)contentLen;
    for (int i = 0; i < count; i++) {
        uint32_t oid = (duplicate && i == count - 1) ? 0 : (uint32_t)i;
        uint8_t item[] = {0x30, 0x08, 0x06, 0x04, 0x2b, 0x7f,
            (uint8_t)(0x81 + (oid >> 7)), (uint8_t)(oid & 0x7f), 0x04, 0x00};
        memcpy(encoded + 4 + i * 10, item, sizeof(item));
    }
    BSL_ASN1_Buffer asn = {BSL_ASN1_TAG_SEQUENCE | BSL_ASN1_TAG_CONSTRUCTED, contentLen + 4, encoded};
    ext = X509_ExtNew(NULL, HITLS_X509_EXT_TYPE_CERT);
    ASSERT_NE(ext, NULL);
    ASSERT_EQ(HITLS_X509_ParseExt(&asn, ext), expected);
    ASSERT_EQ(BSL_LIST_COUNT(ext->extList), expected == HITLS_PKI_SUCCESS ? count : 0);

EXIT:
    X509_ExtFree(ext, true);
#else
    (void)count;
    (void)duplicate;
    (void)expected;
    SKIP_TEST();
#endif
}
/* END_CASE */


/**
 * @test SDV_PKI_OCSP_GET_TLS_FEATURE_TC001
 * @brief Decode ordered TLS Feature integers and reject malformed encodings.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_GET_TLS_FEATURE_TC001(Hex *der, int expectedRet, int count, int first, int second)
{
    HITLS_X509_Cert *cert = NULL;
    HITLS_X509_ExtTlsFeature out = {0};
    BslListNode *node = NULL;
    int32_t *value = NULL;
    int expected[] = {first, second};
    uint32_t i = 0;

    TestMemInit();

    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &cert), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_TLSFEATURE, &out, sizeof(out)), expectedRet);
    if (expectedRet == 0) {
        ASSERT_EQ(BSL_LIST_COUNT(out.features), count);
        for (node = BSL_LIST_FirstNode(out.features); node != NULL; node = BSL_LIST_GetNextNode(out.features, node)) {
            ASSERT_TRUE(i < sizeof(expected) / sizeof(expected[0]));
            value = BSL_LIST_GetData(node);
            ASSERT_EQ(*value, expected[i++]);
        }
    } else {
        ASSERT_TRUE(out.features == NULL);
    }

EXIT:
    HITLS_X509_ClearTlsFeature(&out);
    HITLS_X509_CertFree(cert);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_X509_CERT_RELATIVE_OID_NAME_C18_TC001
 * @precon X.509 name parsing is enabled. Run with and without HITLS_PKI_MTC.
 * @brief Parse RELATIVE-OID values on CN, O and id-rdna-trustAnchorID and check OID and PEM registration.
 * @expect CN and O always reject RELATIVE-OID. Only MTC builds accept it on id-rdna-trustAnchorID
 *         and register the MTC OIDs and PEM labels.
 */
/* BEGIN_CASE */
void SDV_X509_CERT_RELATIVE_OID_NAME_C18_TC001(void)
{
    TestMemInit();

    /* RDN SEQUENCE contents (without outer Name SEQUENCE):
     * 1) CN (2.5.4.3 = 55 04 03) with RELATIVE-OID (0x0D) value */
    static uint8_t cnRelOidAttr[] = {
        0x06, 0x03, 0x55, 0x04, 0x03,
        0x0D, 0x03, 0x82, 0xDB, 0x4E
    };
    static uint8_t cnRelOidName[] = {
        0x31, 0x0C, 0x30, 0x0A,
        0x06, 0x03, 0x55, 0x04, 0x03,
        0x0D, 0x03, 0x82, 0xDB, 0x4E
    };
    /* 2) O (2.5.4.10 = 55 04 0A) with RELATIVE-OID (0x0D) value */
    static uint8_t orgRelOidAttr[] = {
        0x06, 0x03, 0x55, 0x04, 0x0A,
        0x0D, 0x03, 0x82, 0xDB, 0x4E
    };
    static uint8_t orgRelOidName[] = {
        0x31, 0x0C, 0x30, 0x0A,
        0x06, 0x03, 0x55, 0x04, 0x0A,
        0x0D, 0x03, 0x82, 0xDB, 0x4E
    };
    /* 3) id-rdna-trustAnchorID (1.3.6.1.5.5.7.25.3 = 2B 06 01 05 05 07 19 03) with RELATIVE-OID (0x0D) value */
    static uint8_t taiRelOidAttr[] = {
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03,
        0x0D, 0x04, 0x82, 0xDB, 0x4E, 0x01
    };
    static uint8_t taiRelOidName[] = {
        0x31, 0x12, 0x30, 0x10,
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03,
        0x0D, 0x04, 0x82, 0xDB, 0x4E, 0x01
    };

    HITLS_X509_NameNode node = {0};
    BslList *nameList = NULL;

    /* CN with RELATIVE-OID must be rejected in BOTH MTC=OFF and MTC=ON */
    BSL_ASN1_Buffer cnAttrBuf = { BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        (uint32_t)sizeof(cnRelOidAttr), cnRelOidAttr };
    ASSERT_EQ(HITLS_X509_ParseNameNode(&cnAttrBuf, &node), HITLS_X509_ERR_PARSE_STR);
    nameList = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    ASSERT_TRUE(nameList != NULL);
    BSL_ASN1_Buffer cnNameBuf = { BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        (uint32_t)sizeof(cnRelOidName), cnRelOidName };
    ASSERT_EQ(HITLS_X509_ParseNameList(&cnNameBuf, nameList), HITLS_X509_ERR_PARSE_STR);
    BSL_LIST_FREE(nameList, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeParsedNameNode);

    /* O with RELATIVE-OID must be rejected in BOTH MTC=OFF and MTC=ON */
    (void)memset(&node, 0, sizeof(node));
    BSL_ASN1_Buffer orgAttrBuf = { BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        (uint32_t)sizeof(orgRelOidAttr), orgRelOidAttr };
    ASSERT_EQ(HITLS_X509_ParseNameNode(&orgAttrBuf, &node), HITLS_X509_ERR_PARSE_STR);
    nameList = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    ASSERT_TRUE(nameList != NULL);
    BSL_ASN1_Buffer orgNameBuf = { BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        (uint32_t)sizeof(orgRelOidName), orgRelOidName };
    ASSERT_EQ(HITLS_X509_ParseNameList(&orgNameBuf, nameList), HITLS_X509_ERR_PARSE_STR);
    BSL_LIST_FREE(nameList, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeParsedNameNode);

    /* id-rdna-trustAnchorID with RELATIVE-OID: accepted ONLY under HITLS_PKI_MTC */
    (void)memset(&node, 0, sizeof(node));
    BSL_ASN1_Buffer taiAttrBuf = { BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        (uint32_t)sizeof(taiRelOidAttr), taiRelOidAttr };
    nameList = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    ASSERT_TRUE(nameList != NULL);
    BSL_ASN1_Buffer taiNameBuf = { BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        (uint32_t)sizeof(taiRelOidName), taiRelOidName };

    static uint8_t mtcProofOid[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43 };
    static uint8_t unsignedOid[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24 };
    BSL_ASN1_Buffer mtcAlgBuf = { BSL_ASN1_TAG_OBJECT_ID, (uint32_t)sizeof(mtcProofOid), mtcProofOid };
    BSL_ASN1_Buffer unsAlgBuf = { BSL_ASN1_TAG_OBJECT_ID, (uint32_t)sizeof(unsignedOid), unsignedOid };
    BSL_ASN1_Buffer emptyParam = {0};
    BSL_ASN1_Buffer nullParam = { BSL_ASN1_TAG_NULL, 0, NULL };
    HITLS_X509_Asn1AlgId parsedAlg = {0};

#ifdef HITLS_PKI_MTC
    ASSERT_EQ(HITLS_X509_ParseNameNode(&taiAttrBuf, &node), HITLS_PKI_SUCCESS);
    ASSERT_EQ(node.nameValue.tag, BSL_ASN1_TAG_RALATIVE_ID);
    ASSERT_EQ(node.nameValue.len, 4u);
    ASSERT_EQ(HITLS_X509_ParseNameList(&taiNameBuf, nameList), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(nameList), 2);

    /* C18: Empty RELATIVE-OID (0x0D 0x00) under id-rdna-trustAnchorID must fail with PARSE_STR, not MALLOC_FAIL */
    static uint8_t taiEmptyRelOidAttr[] = {
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03,
        0x0D, 0x00
    };
    static uint8_t taiEmptyRelOidName[] = {
        0x31, 0x0E,
        0x30, 0x0C,
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03,
        0x0D, 0x00
    };
    BSL_ASN1_Buffer taiEmptyAttrBuf = { BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        (uint32_t)sizeof(taiEmptyRelOidAttr), taiEmptyRelOidAttr };
    BSL_ASN1_Buffer taiEmptyNameBuf = { BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        (uint32_t)sizeof(taiEmptyRelOidName), taiEmptyRelOidName };
    (void)memset(&node, 0, sizeof(node));
    ASSERT_EQ(HITLS_X509_ParseNameNode(&taiEmptyAttrBuf, &node), HITLS_X509_ERR_PARSE_STR);
    BSL_LIST_FREE(nameList, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeParsedNameNode);
    nameList = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    ASSERT_TRUE(nameList != NULL);
    ASSERT_EQ(HITLS_X509_ParseNameList(&taiEmptyNameBuf, nameList), HITLS_X509_ERR_PARSE_STR);

    ASSERT_EQ(HITLS_X509_ParseSignAlgInfo(&mtcAlgBuf, &emptyParam, &parsedAlg), HITLS_PKI_SUCCESS);
    ASSERT_EQ(parsedAlg.algId, BSL_CID_MTC_PROOF);
    ASSERT_EQ(HITLS_X509_ParseSignAlgInfo(&mtcAlgBuf, &nullParam, &parsedAlg), HITLS_X509_ERR_SIGN_PARAM);
    ASSERT_EQ(HITLS_X509_ParseSignAlgInfo(&unsAlgBuf, &emptyParam, &parsedAlg), HITLS_PKI_SUCCESS);
    ASSERT_EQ(parsedAlg.algId, BSL_CID_ALG_UNSIGNED);
    ASSERT_EQ(HITLS_X509_ParseSignAlgInfo(&unsAlgBuf, &nullParam, &parsedAlg), HITLS_X509_ERR_SIGN_PARAM);
#else
    ASSERT_EQ(HITLS_X509_ParseNameNode(&taiAttrBuf, &node), HITLS_X509_ERR_PARSE_STR);
    ASSERT_EQ(HITLS_X509_ParseNameList(&taiNameBuf, nameList), HITLS_X509_ERR_PARSE_STR);

    ASSERT_EQ(HITLS_X509_ParseSignAlgInfo(&mtcAlgBuf, &emptyParam, &parsedAlg), HITLS_X509_ERR_ALG_OID);
    ASSERT_EQ(HITLS_X509_ParseSignAlgInfo(&unsAlgBuf, &emptyParam, &parsedAlg), HITLS_X509_ERR_ALG_OID);
    (void)nullParam;
#endif

#ifdef HITLS_BSL_PEM
    char logEntryPem[] =
        "-----BEGIN TBS CERTIFICATE LOG ENTRY-----\n"
        "AAAA\n"
        "-----END TBS CERTIFICATE LOG ENTRY-----\n";
    BSL_PEM_Symbol sym = {0};
    const char *pemType = NULL;
    int32_t pemRet = BSL_PEM_GetSymbolAndType(logEntryPem, (uint32_t)strlen(logEntryPem), &sym, &pemType);
#ifdef HITLS_PKI_MTC
    ASSERT_EQ(pemRet, BSL_SUCCESS);
    ASSERT_TRUE(pemType != NULL && strcmp(pemType, "TBS_CERT_LOG_ENTRY") == 0);
#else
    ASSERT_NE(pemRet, BSL_SUCCESS);
#endif
#endif

EXIT:
    BSL_LIST_FREE(nameList, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeParsedNameNode);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_X509_CERT_SET_DN_EMPTY_ATTR_TC001
 * @title Copy a parsed DN that contains an empty attribute value into a new certificate
 * @precon X.509 cert generation is enabled.
 * @brief Parse a CSR whose subject contains an empty PrintableString countryName, copy the
 *        subject into a new certificate as subject and issuer, encode the copied subject and free.
 * @expect Parsing, copying, encoding and freeing succeed without an invalid free.
 */
/* BEGIN_CASE */
void SDV_X509_CERT_SET_DN_EMPTY_ATTR_TC001(Hex *csrData)
{
    TestMemInit();
    TestRandInit();
    HITLS_X509_Csr *csr = NULL;
    HITLS_X509_Cert *cert = NULL;
    BslList *subject = NULL;
    BSL_Buffer buf = { csrData->x, csrData->len };
    BSL_Buffer encodeDn = {0};

    ASSERT_EQ(HITLS_X509_CsrParseBuff(BSL_FORMAT_ASN1, &buf, &csr), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CsrCtrl(csr, HITLS_X509_GET_SUBJECT_DN, &subject, sizeof(BslList *)), 0);
    cert = HITLS_X509_CertNew();
    ASSERT_NE(cert, NULL);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_SUBJECT_DN, subject, sizeof(BslList)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_SET_ISSUER_DN, subject, sizeof(BslList)), 0);
#ifdef HITLS_PKI_X509_CRT_AUTH
    ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ENCODE_SUBJECT_DN, &encodeDn, sizeof(BslList *)), 0);
    static const uint8_t expectDn[] = {
        0x30, 0x0b, 0x31, 0x09, 0x30, 0x07, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x00
    };
    ASSERT_EQ(encodeDn.dataLen, sizeof(expectDn));
    ASSERT_COMPARE("empty DN attr", encodeDn.data, encodeDn.dataLen, (uint8_t *)expectDn, sizeof(expectDn));
#endif
EXIT:
    BSL_SAL_Free(encodeDn.data);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CsrFree(csr);
}
/* END_CASE */
