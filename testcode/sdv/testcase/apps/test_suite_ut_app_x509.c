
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
#include <string.h>
#include "test.h"
#include "stub_utils.h"
#include "crypt_eal_rand.h"
#include "bsl_asn1.h"
#include "bsl_uio.h"
#include "bsl_types.h"
#include "bsl_errno.h"
#include "bsl_sal.h"
#include "sal_file.h"
#include "uio_abstraction.h"
#include "crypt_errno.h"
#include "app_opt.h"
#include "app_print.h"
#include "app_errno.h"
#include "app_function.h"
#include "app_x509.h"

/* END_HEADER */
#define X509_MAX_ARGC 22

typedef struct {
    int argc;
    char **argv;
    int expect;
} OptTestData;

static void PreProcArgs(char *args, int *argc, char **argv)
{
    uint32_t len = strlen(args);
    argv[(*argc)++] = args;
    for (uint32_t i = 0; i < len; i++) {
        if (args[i] == ' ') {
            args[i] = '\0';
            argv[(*argc)++] = args + i + 1;
        }
    }
}

static int32_t CompareOutByFile(char *file1, char *file2)
{
    int ret = 1;
    BSL_Buffer buff1 = {0};
    BSL_Buffer buff2 = {0};
    ASSERT_EQ(BSL_SAL_ReadFile(file1, &buff1.data, &buff1.dataLen), 0);
    ASSERT_EQ(BSL_SAL_ReadFile(file2, &buff2.data, &buff2.dataLen), 0);
    ASSERT_EQ(buff1.dataLen, buff2.dataLen);
    ASSERT_COMPARE("Compare out data", buff1.data, buff1.dataLen, buff2.data, buff2.dataLen);
    ret = 0;
EXIT:
    BSL_SAL_Free(buff1.data);
    BSL_SAL_Free(buff2.data);
    return ret;
}

static int32_t CompareOutByData(char *file1, Hex *data)
{
    int ret = 1;
    BSL_Buffer buff = {0};
    ASSERT_EQ(BSL_SAL_ReadFile(file1, &buff.data, &buff.dataLen), 0);
    ASSERT_EQ(buff.dataLen, data->len);
    ASSERT_COMPARE("Compare out data", buff.data, buff.dataLen, data->x, data->len);
    ret = 0;
EXIT:
    BSL_SAL_Free(buff.data);
    return ret;
}

/* INCLUDE_SOURCE  ${HITLS_ROOT_PATH}/apps/src/app_print.c ${HITLS_ROOT_PATH}/apps/src/app_x509.c
 * ${HITLS_ROOT_PATH}/apps/src/app_opt.c ${HITLS_ROOT_PATH}/apps/src/app_utils.c */

/**
 * @test   UT_HITLS_APP_X509_InvalidOpt_TC001
 * @title  Test the invalid parameters of the x509 command.
 * @brief  Enter parameters and return the error code expectRet.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_X509_InvalidOpt_TC001(char *opts, int expectRet)
{
    int argc = 0;
    char *argv[X509_MAX_ARGC] = {0};
    char *tmp = strdup(opts);
    ASSERT_NE(tmp, NULL);
    PreProcArgs(tmp, &argc, argv);
    ASSERT_EQ(AppPrintErrorUioInit(stderr), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_X509Main(argc, argv), expectRet);

EXIT:
    AppPrintErrorUioUnInit();
    BSL_SAL_Free(tmp);
}
/* END_CASE */

/**
 * @test   UT_HITLS_APP_X509_NormalOpt_TC001
 * @title  Test the normal parameters of the x509 command.
 * @brief  Enter parameters and return HITLS_APP_SUCCESS.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_X509_NormalOpt_TC001(char *opts)
{
    int argc = 0;
    char *argv[X509_MAX_ARGC] = {0};
    char *tmp = strdup(opts);
    ASSERT_NE(tmp, NULL);
    PreProcArgs(tmp, &argc, argv);
    ASSERT_EQ(AppPrintErrorUioInit(stderr), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_X509Main(argc, argv), HITLS_APP_SUCCESS);

EXIT:
    AppPrintErrorUioUnInit();
    BSL_SAL_Free(tmp);
}
/* END_CASE */

/**
 * @test   UT_HITLS_APP_X509_FormatConvert_TC001
 * @title  Test certificate format conversion.
 * @brief  The input format is 'inform', the output format is 'outform', and the output result is the same as that of
 *         out.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_X509_FormatConvert_TC001(char *opts, char *outFile, char *expectFile)
{
    int argc = 0;
    char *argv[X509_MAX_ARGC] = {0};
    char *tmp = strdup(opts);
    ASSERT_NE(tmp, NULL);
    PreProcArgs(tmp, &argc, argv);

    ASSERT_EQ(AppPrintErrorUioInit(stderr), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_X509Main(argc, argv), 0);
    ASSERT_EQ(CompareOutByFile(outFile, expectFile), HITLS_APP_SUCCESS);

EXIT:
    AppPrintErrorUioUnInit();
    BSL_SAL_Free(tmp);
    remove(outFile);
}
/* END_CASE */

/**
 * @test   UT_HITLS_APP_X509_Print_TC001
 * @title  Test certificate text and selected output.
 * @brief  Compare output only when expected bytes are supplied.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_X509_Print_TC001(char *opts, char *outFile, Hex *expectOut)
{
    int argc = 0;
    char *argv[X509_MAX_ARGC] = {0};
    char *tmp = strdup(opts);
    ASSERT_NE(tmp, NULL);
    PreProcArgs(tmp, &argc, argv);

    ASSERT_EQ(AppPrintErrorUioInit(stderr), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_X509Main(argc, argv), 0);
    if (expectOut != NULL && expectOut->len != 0) {
        ASSERT_EQ(CompareOutByData(outFile, expectOut), HITLS_APP_SUCCESS);
    }

EXIT:
    AppPrintErrorUioUnInit();
    BSL_SAL_Free(tmp);
    remove(outFile);
}
/* END_CASE */

/**
 * @test   UT_HITLS_APP_X509_CheckKeyBeforeOutput_TC001
 * @title  Test that key pair checking precedes output.
 * @brief  A failed key pair check must not overwrite the output file.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_X509_CheckKeyBeforeOutput_TC001(void)
{
    char *argv[] = {"x509",
                    "-in",
                    "../testdata/cert/asn1/print/rsa_pss.root.crt",
                    "-serial",
                    "-checkkey",
                    "../testdata/cert/asn1/print/rsa.intca.key",
                    "-noout",
                    "-out",
                    "./x509-checkkey.out"};
    uint8_t expected[] = "unchanged\n";
    Hex expectedHex = {expected, sizeof(expected) - 1};

    ASSERT_EQ(BSL_SAL_WriteFile("./x509-checkkey.out", expected, sizeof(expected) - 1), BSL_SUCCESS);
    ASSERT_EQ(AppPrintErrorUioInit(stderr), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_X509Main(sizeof(argv) / sizeof(argv[0]), argv), HITLS_APP_X509_FAIL);
    ASSERT_EQ(CompareOutByData("./x509-checkkey.out", &expectedHex), HITLS_APP_SUCCESS);

EXIT:
    AppPrintErrorUioUnInit();
    remove("./x509-checkkey.out");
}
/* END_CASE */

/**
 * @test   UT_HITLS_APP_X509_StateReset_TC001
 * @title  Test x509 print state reset.
 * @brief  Invoke x509 twice and verify that the second invocation does not retain the first extension selection.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_X509_StateReset_TC001(void)
{
    char *firstArgv[] = {"x509",
                         "-in",
                         "../testdata/cert/asn1/print/rsa_pss.root.crt",
                         "-ext",
                         "basicConstraints",
                         "-noout",
                         "-out",
                         "./x509-first.out"};
    char *secondArgv[] = {"x509",
                          "-in",
                          "../testdata/cert/asn1/print/rsa_pss.root.crt",
                          "-subject",
                          "-noout",
                          "-out",
                          "./x509-second.out"};
    uint8_t expected[] = "subject: C = GB, CN = test_rootCa\n";
    Hex expectedHex = {expected, sizeof(expected) - 1};

    ASSERT_EQ(AppPrintErrorUioInit(stderr), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_X509Main(sizeof(firstArgv) / sizeof(firstArgv[0]), firstArgv), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_X509Main(sizeof(secondArgv) / sizeof(secondArgv[0]), secondArgv), HITLS_APP_SUCCESS);
    ASSERT_EQ(CompareOutByData("./x509-second.out", &expectedHex), HITLS_APP_SUCCESS);

EXIT:
    AppPrintErrorUioUnInit();
    remove("./x509-first.out");
    remove("./x509-second.out");
}
/* END_CASE */

/**
 * @test   UT_HITLS_APP_X509_EmptyExtensionName_TC001
 * @title  Test an empty extension name.
 * @brief  Ignore an empty first extension list and its later occurrences.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_X509_EmptyExtensionName_TC001(void)
{
    char *argv[] = {"x509",
                    "-in",
                    "../testdata/cert/asn1/print/rsa_pss.root.crt",
                    "-ext",
                    "",
                    "-ext",
                    "basicConstraints",
                    "-noout",
                    "-out",
                    "./x509-empty-ext.out"};
    uint8_t expected[] = "No matching extensions in certificate\n";
    Hex expectedHex = {expected, sizeof(expected) - 1};

    ASSERT_EQ(AppPrintErrorUioInit(stderr), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_X509Main(sizeof(argv) / sizeof(argv[0]), argv), HITLS_APP_SUCCESS);
    ASSERT_EQ(CompareOutByData("./x509-empty-ext.out", &expectedHex), HITLS_APP_SUCCESS);

EXIT:
    AppPrintErrorUioUnInit();
    remove("./x509-empty-ext.out");
}
/* END_CASE */

STUB_DEFINE_RET3(int32_t, CRYPT_EAL_RandbytesEx, CRYPT_EAL_LibCtx *, uint8_t *, uint32_t);

static int32_t StubSerialRand(CRYPT_EAL_LibCtx *libCtx, uint8_t *buf, uint32_t len)
{
    const uint8_t serial[20] = {0x81};
    if (libCtx != NULL || len != sizeof(serial)) {
        real_CRYPT_EAL_RandbytesEx_func_t randBytes = get_real_CRYPT_EAL_RandbytesEx();
        return randBytes == NULL ? HITLS_APP_CRYPTO_FAIL : randBytes(libCtx, buf, len);
    }
    STUB_RESTORE(CRYPT_EAL_RandbytesEx);
    memcpy(buf, serial, sizeof(serial));
    return CRYPT_SUCCESS;
}

/**
 * @test   UT_HITLS_APP_X509_RandomSerial_TC001
 * @title  Test the DER length of a randomly generated serial number.
 * @brief  Verify that clearing the high bit avoids a leading zero in the DER INTEGER.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_X509_RandomSerial_TC001(void)
{
    char *argv[] = {"x509",
                     "-req",
                     "-in",
                     "../testdata/cert/asn1/print/rsa_pss.root.csr",
                     "-signkey",
                     "../testdata/cert/asn1/print/rsa_pss.root.key",
                     "-outform",
                     "DER",
                     "-out",
                     "./x509-rand-serial.crt"};
    BSL_Buffer encode = {0};
    ASSERT_EQ(AppPrintErrorUioInit(stderr), HITLS_APP_SUCCESS);
    STUB_REPLACE(CRYPT_EAL_RandbytesEx, StubSerialRand);
    ASSERT_EQ(HITLS_X509Main(sizeof(argv) / sizeof(argv[0]), argv), HITLS_APP_SUCCESS);
    ASSERT_EQ(BSL_SAL_ReadFile("./x509-rand-serial.crt", &encode.data, &encode.dataLen), BSL_SUCCESS);

    uint8_t *p = encode.data;
    uint8_t seq = BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE;
    uint32_t certLen, tbsLen, serialLen;
    ASSERT_EQ(BSL_ASN1_DecodeTagLen(seq, &p, &encode.dataLen, &certLen), BSL_SUCCESS);
    ASSERT_EQ(BSL_ASN1_DecodeTagLen(seq, &p, &certLen, &tbsLen), BSL_SUCCESS);
    if (tbsLen > 0 && *p == 0xA0) {
        uint32_t versionLen;
        ASSERT_EQ(BSL_ASN1_DecodeTagLen(0xA0, &p, &tbsLen, &versionLen), BSL_SUCCESS);
        p += versionLen;
        tbsLen -= versionLen;
    }
    ASSERT_EQ(BSL_ASN1_DecodeTagLen(BSL_ASN1_TAG_INTEGER, &p, &tbsLen, &serialLen), BSL_SUCCESS);
    uint8_t expected[20] = {0x01};
    ASSERT_COMPARE("serial number", p, serialLen, expected, sizeof(expected));

EXIT:
    STUB_RESTORE(CRYPT_EAL_RandbytesEx);
    BSL_SAL_Free(encode.data);
    AppPrintErrorUioUnInit();
    remove("./x509-rand-serial.crt");
}
/* END_CASE */
