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
/* INCLUDE_BASE test_suite_sdv_eal_rsa */

/* BEGIN_HEADER */
#include "bsl_params.h"
#include "bsl_err.h"
#include "crypt_params_key.h"
#include "crypt_local_types.h"
#include "stub_utils.h"

/* END_HEADER */
/**
 * @test   SDV_CRYPTO_RSA_NEW_API_TC001
 * @title  RSA CRYPT_EAL_PkeyNewCtx test.
 * @precon nan
 * @brief
 *    1. Call the CRYPT_EAL_PkeyNewCtx method to create ctx, algId is CRYPT_PKEY_RSA, expected result 1.
 *    2. Release the ctx.
 *    3. Repeat steps 1 to 2 for 100 times.
 * @expect
 *    1. The returned result is not empty.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_NEW_API_TC001(int isProvider)
{
    TestMemInit();
    CRYPT_EAL_PkeyCtx *pkey = NULL;

    /* Run 100 times */
    for (int i = 0; i < 100; i++) {
        pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
        ASSERT_TRUE(pkey != NULL);

        CRYPT_EAL_PkeyFreeCtx(pkey);
    }
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_CRYPTO_RSA_OAEP_LABEL_DUP_TC001
 * @brief A duplicated RSA context retains an independent OAEP label.
 * @expect Ciphertext from the duplicate decrypts with the original context.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_OAEP_LABEL_DUP_TC001(void)
{
#if !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_RSAES_OAEP) || !defined(HITLS_CRYPTO_RSA_ENCRYPT) || \
    !defined(HITLS_CRYPTO_RSA_DECRYPT) || !defined(HITLS_CRYPTO_RSA_GEN) || !defined(HITLS_CRYPTO_DRBG)
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    uint8_t label[] = {1, 2, 3};
    uint8_t plaintext[] = {4, 5, 6};
    uint8_t ciphertext[128] = {0};
    uint8_t decoded[128] = {0};
    uint32_t ciphertextLen = sizeof(ciphertext);
    uint32_t decodedLen = sizeof(decoded);
    CRYPT_MD_AlgId hashId = CRYPT_MD_SHA256;
    BSL_Param oaepParam[] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &hashId, sizeof(hashId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &hashId, sizeof(hashId), 0},
        BSL_PARAM_END};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyCtx *source = NULL;
    CRYPT_EAL_PkeyCtx *copy = NULL;

    SetRsaPara(&para, e, sizeof(e), 1024);
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    source = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    ASSERT_TRUE(source != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(source, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(source), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(source, CRYPT_CTRL_SET_RSA_RSAES_OAEP, oaepParam, 0), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(source, CRYPT_CTRL_SET_RSA_OAEP_LABEL, label, sizeof(label)), CRYPT_SUCCESS);
    copy = CRYPT_EAL_PkeyDupCtx(source);
    ASSERT_TRUE(copy != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyEncrypt(copy, plaintext, sizeof(plaintext), ciphertext, &ciphertextLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyDecrypt(source, ciphertext, ciphertextLen, decoded, &decodedLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("OAEP plaintext", plaintext, sizeof(plaintext), decoded, decodedLen);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(copy);
    CRYPT_EAL_PkeyFreeCtx(source);
    TestRandDeInit();
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_NEW_API_TC002
 * @title  RSA CRYPT_EAL_PkeyNewCtx test: Malloc failed.
 * @precon Mock BSL_SAL_Malloc to malloc_fail.
 * @brief
 *    1. Call the CRYPT_EAL_PkeyNewCtx method to create ctx, algId is CRYPT_PKEY_RSA, expected result 1.
 *    2. Release the ctx.
 *    3. Reset the BSL_SAL_Malloc.
 * @expect
 *    1. Failed to create the ctx.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_NEW_API_TC002(int isProvider)
{
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    STUB_REPLACE(BSL_SAL_Malloc, malloc_fail);

    TestMemInit();
    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey == NULL);

EXIT:
    STUB_RESTORE(BSL_SAL_Malloc);
    STUB_RESTORE(BN_Gcd);
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_PARA_API_TC001
 * @title  RSA CRYPT_EAL_PkeySetPara: The e value of para is invalid.
 * @precon Create the contexts of the rsa algorithm.
 * @brief
 *    1. Call the CRYPT_EAL_PkeySetPara method:
 *       (1) e = NULL, expected result 1.
 *       (2) e len = 0, expected result 1.
 *       (3) e = 0, expected result 2.
 *       (4) e is even, expected result 2.
 *       (5) e len = 1025, expected result 1.
 * @expect
 *    1. CRYPT_EAL_ERR_NEW_PARA_FAIL
 *    2. CRYPT_RSA_ERR_E_VALUE
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_PARA_API_TC001(int isProvider)
{
    uint8_t e[] = {1, 0, 1};
    uint8_t e2[] = {1, 0};
    uint8_t e0[] = {0, 0, 0};
    uint8_t longE[1025] = {0};
    longE[0] = 0x01;
    longE[1024] = 0x01;  // The tail of 1024 is set to 1.
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyCtx *pkey = NULL;

    SetRsaPara(&para, e, 3, 1024);  // bits: 1024 is valid

    TestMemInit();

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    para.para.rsaPara.e = NULL;
    ASSERT_TRUE_AND_LOG("e = NULL", CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_EAL_ERR_NEW_PARA_FAIL);

    para.para.rsaPara.eLen = 0;
    ASSERT_TRUE_AND_LOG("e len = 0", CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_EAL_ERR_NEW_PARA_FAIL);

    para.para.rsaPara.e = e0;
    para.para.rsaPara.eLen = 1;
    ASSERT_TRUE_AND_LOG("e = 0", CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_RSA_ERR_E_VALUE);

    para.para.rsaPara.eLen = 2;
    para.para.rsaPara.e = e2;
    ASSERT_TRUE_AND_LOG("e is even", CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_RSA_ERR_E_VALUE);

    para.para.rsaPara.eLen = 1025;  // 1025 is invalid, but the length is sufficient.
    para.para.rsaPara.e = longE;
    ASSERT_TRUE_AND_LOG("e len = 1025", CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_EAL_ERR_NEW_PARA_FAIL);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_PARA_API_TC002
 * @title  RSA CRYPT_EAL_PkeySetPara: The bits value of para is invalid.
 * @precon Create the contexts of the rsa algorithm.
 * @brief
 *    1. Call the CRYPT_EAL_PkeySetPara method with invalid bits, expected result 1.
 * @expect
 *    1. CRYPT_EAL_ERR_NEW_PARA_FAIL
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_PARA_API_TC002(int bits, int isProvider)
{
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};

    SetRsaPara(&para, e, 3, bits);  // eLen = 3

    TestMemInit();

    CRYPT_EAL_PkeyCtx *pkey = NULL;
    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_EAL_ERR_NEW_PARA_FAIL);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_PARA_API_TC003
 * @title  RSA CRYPT_EAL_PkeySetPara: Success.
 * @precon Create the contexts of the rsa algorithm.
 * @brief
 *    1. Call the CRYPT_EAL_PkeySetPara method, key len is 1024|1025|5120|16384 bits, expected result 1.
 * @expect
 *    1. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_PARA_API_TC003(int isProvider)
{
    uint8_t e3[] = {1, 0, 1};
    uint8_t e5[] = {1, 0, 0, 0, 1};
    uint8_t e7[] = {1, 0, 0, 0, 0, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyCtx *pkey = NULL;

    TestMemInit();

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    SetRsaPara(&para, e3, 3, 1024);  // Valid parameters: elen = 3, bits =1024
    ASSERT_TRUE_AND_LOG("1k key", CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_SUCCESS);

    para.para.rsaPara.bits = 1025;
    ASSERT_TRUE_AND_LOG("1025 bits key", CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_SUCCESS);

    SetRsaPara(&para, e5, 5, 5120);
    ASSERT_TRUE_AND_LOG("5k key", CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_SUCCESS);

    SetRsaPara(&para, e7, 7, 16384);
    ASSERT_TRUE_AND_LOG("16k key", CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_SUCCESS);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_GEN_API_TC001
 * @title  RSA CRYPT_EAL_PkeyGen: No regist rand.
 * @precon Create the contexts of the rsa algorithm and set para.
 * @brief
 *    1. Call the CRYPT_EAL_PkeyGen method to generate a key pair, expected result 1.
 * @expect
 *    1. Failed to genrate a key pair, the return value is CRYPT_NO_REGIST_RAND.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_GEN_API_TC001(int isProvider)
{
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};

    SetRsaPara(&para, e, 3, 1024);  // Valid parameters: elen = 3, bits =1024

    TestMemInit();

    CRYPT_EAL_PkeyCtx *pkey = NULL;
    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_NO_REGIST_RAND);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_GET_PUB_API_TC001
 * @title  RSA CRYPT_EAL_PkeyGetPub test.
 * @precon 1. Create the context of the rsa algorithm.
 *         2. Initialize the DRBG.
 * @brief
 *    1. Call the CRYPT_EAL_PkeyGetPub method without public key, expected result 1
 *    2. Set para and generate a key pair, expected result 2
 *    3. Call the CRYPT_EAL_PkeyGetPub method:
 *       (1) pkey = NULL, expected result 1.
 *       (2) pub = NULL, expected result 1.
 *       (3) n = NULL, expected result 1.
 *       (4) n != NULL and nLen = 0, expected result 3.
 *       (5) e = NULL, expected result 1.
 *       (6) e != NULL, eLen = 0, expected result 3.
 * @expect
 *    1. CRYPT_NULL_INPUT
 *    2. CRYPT_SUCCESS
 *    3. CRYPT_BN_BUFF_LEN_NOT_ENOUGH
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_GET_PUB_API_TC001(int isProvider)
{
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyPub pubKey = {0};
    uint8_t pubE[600];
    uint8_t pubN[600];

    SetRsaPara(&para, e, 3, 1024);
    SetRsaPubKey(&pubKey, pubE, 600, pubN, 600);  // 600 bytes > 1024 bits

    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    /* Missing public key */
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey, &pubKey), CRYPT_NULL_INPUT);

    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(NULL, &pubKey), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey, NULL), CRYPT_NULL_INPUT);

    /* n = NULL */
    pubKey.key.rsaPub.n = NULL;
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey, &pubKey), CRYPT_NULL_INPUT);
    pubKey.key.rsaPub.n = pubN;

    /* n != NULL and nLen = 0 */
    pubKey.key.rsaPub.nLen = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey, &pubKey), CRYPT_BN_BUFF_LEN_NOT_ENOUGH);
    pubKey.key.rsaPub.nLen = 600;

    /* e = NULL */
    pubKey.key.rsaPub.e = NULL;
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey, &pubKey), CRYPT_NULL_INPUT);
    pubKey.key.rsaPub.e = pubE;

    /* e != NULL, eLen = 0 */
    pubKey.key.rsaPub.eLen = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey, &pubKey), CRYPT_BN_BUFF_LEN_NOT_ENOUGH);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_GET_PRV_API_TC001
 * @title  RSA CRYPT_EAL_PkeyGetPrv: Bad private key.
 * @precon 1. Create the context of the rsa algorithm.
 *         2. Initialize the DRBG.
 * @brief
 *    1. Call the CRYPT_EAL_PkeyGetPrv method without private key, expected result 1
 *    2. Set para and generate a key pair, expected result 2
 *    3. Call the CRYPT_EAL_PkeyGetPrv method:
 *       (1) pkey = NULL, expected result 1.
 *       (2) prv = NULL, expected result 1.
 *       (3) p = NULL and q = NULL, expected result 2.
 *       (4) p = NULL and q != NULL, expected result 1.
 *       (5) p != NULL and q != NULL, expected result 2.
 *       (6) d = NULL, expected result 1.
 * @expect
 *    1. CRYPT_NULL_INPUT
 *    2. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_GET_PRV_API_TC001(int isProvider)
{
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    CRYPT_EAL_PkeyPrv prvKey = {0};

    CRYPT_EAL_PkeyPara para = {0};
    uint8_t e[] = {1, 0, 1};
    uint8_t prvD[600];
    uint8_t prvN[600];
    uint8_t prvP[600];
    uint8_t prvQ[600];

    SetRsaPrvKey(&prvKey, prvN, 600, prvD, 600);
    SetRsaPara(&para, e, 3, 1024);

    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    /* Missing private key */
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey), CRYPT_NULL_INPUT);

    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(NULL, &prvKey), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey, NULL), CRYPT_NULL_INPUT);

    /* p is NULL and q is NULL */
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey), CRYPT_SUCCESS);

    /* p = NULL and q != NULL */
    prvKey.key.rsaPrv.q = prvQ;
    prvKey.key.rsaPrv.qLen = 600;
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey), CRYPT_NULL_INPUT);

    /* p != NULL and q != NULL */
    prvKey.key.rsaPrv.p = prvP;
    prvKey.key.rsaPrv.pLen = 600;
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey), CRYPT_SUCCESS);

    /* d = NULL */
    prvKey.key.rsaPrv.d = NULL;
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey), CRYPT_NULL_INPUT);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_SET_PRV_API_TC001
 * @title  RSA CRYPT_EAL_PkeySetPrv: Bad private key.
 * @precon Create the contexts of the rsa algorithm and set para:
 *         pkey1: Generate a key pair.
 *         pkey2: set the private key.
 * @brief
 *    1. Call the CRYPT_EAL_PkeySetPrv method:
 *       (1) d is 0, expected result 1.
 *       (2) d is 1, expected result 1.
 *       (3) n is 0, expected result 2.
 *       (4) p is 0, expected result 1.
 *       (5) q is 0, expected result 1.
 *       (6) nLen is 2049, expected result 2.
 *       (7) p is null, expected result 3.
 *       (8) Import qInv larger than p, expected result 4 when decrypting.
 * @expect
 *    1. CRYPT_RSA_ERR_INPUT_VALUE
 *    2. CRYPT_RSA_ERR_KEY_BITS
 *    3. CRYPT_RSA_NO_KEY_INFO
 *    4. CRYPT_INVALID_ARG
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_SET_PRV_API_TC001(int isProvider)
{
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    CRYPT_EAL_PkeyCtx *pkey2 = NULL;
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyPrv prvKey = {0};
    uint8_t e[] = {1, 0, 1};
    uint8_t prvD[600];
    uint8_t prvN[2500];
    uint8_t prvP[600];
    uint8_t prvQ[600];
    uint8_t prvE[600];
    uint8_t prvDP[600];
    uint8_t prvDQ[600];
    uint8_t oversizedQInv[600];
    uint8_t plaintext[128] = {0};
    uint8_t ciphertext[600];
    uint8_t decrypted[600];
    uint32_t ciphertextLen = sizeof(ciphertext);
    uint32_t decryptedLen = sizeof(decrypted);
    int32_t pad = CRYPT_RSA_NO_PAD;

    SetRsaPrvKey(&prvKey, prvN, 600, prvD, 600);
    SetRsaPara(&para, e, 3, 1024);

    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    pkey2 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL && pkey2 != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPara(pkey2, &para) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyGen(pkey) == CRYPT_SUCCESS);

    ASSERT_TRUE(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey) == CRYPT_SUCCESS);

    memset(prvD, 0x00, sizeof(prvD));
    ASSERT_TRUE_AND_LOG("d is 0", CRYPT_EAL_PkeySetPrv(pkey2, &prvKey) == CRYPT_RSA_ERR_INPUT_VALUE);

    prvD[sizeof(prvD) - 1] = 1;
    ASSERT_TRUE_AND_LOG("d is 1", CRYPT_EAL_PkeySetPrv(pkey2, &prvKey) == CRYPT_RSA_ERR_INPUT_VALUE);

    ASSERT_TRUE(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey) == CRYPT_SUCCESS);
    memset(prvN, 0x00, sizeof(prvN));
    ASSERT_TRUE_AND_LOG("n is 0", CRYPT_EAL_PkeySetPrv(pkey2, &prvKey) == CRYPT_RSA_ERR_KEY_BITS);

    prvKey.key.rsaPrv.q = prvQ;
    prvKey.key.rsaPrv.qLen = 600;  // 600 bytes > 1024 bits
    prvKey.key.rsaPrv.p = prvP;
    prvKey.key.rsaPrv.pLen = 600;  // 600 bytes > 1024 bits

    ASSERT_TRUE(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey) == CRYPT_SUCCESS);
    memset(prvP, 0x00, sizeof(prvP));
    ASSERT_TRUE_AND_LOG("p is 0", CRYPT_EAL_PkeySetPrv(pkey2, &prvKey) == CRYPT_RSA_ERR_INPUT_VALUE);

    ASSERT_TRUE(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey) == CRYPT_SUCCESS);
    memset(prvQ, 0x00, sizeof(prvQ));
    ASSERT_TRUE_AND_LOG("q is 0", CRYPT_EAL_PkeySetPrv(pkey2, &prvKey) == CRYPT_RSA_ERR_INPUT_VALUE);

    ASSERT_TRUE(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey) == CRYPT_SUCCESS);
    prvKey.key.rsaPrv.nLen = 2049;  // 2049 > MAx n len
    ASSERT_TRUE_AND_LOG("nLen is 2049", CRYPT_EAL_PkeySetPrv(pkey2, &prvKey) == CRYPT_RSA_ERR_KEY_BITS);

    prvKey.key.rsaPrv.nLen = 600;  // 600 bytes > 1024 bits
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey) == CRYPT_SUCCESS);
    prvKey.key.rsaPrv.p = NULL;
    ASSERT_TRUE_AND_LOG("p is NULL", CRYPT_EAL_PkeySetPrv(pkey2, &prvKey) == CRYPT_RSA_NO_KEY_INFO);
    prvKey.key.rsaPrv.p = prvP;

    prvKey.key.rsaPrv.e = prvE;
    prvKey.key.rsaPrv.eLen = 600;
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey), CRYPT_SUCCESS);
    ASSERT_COMPARE("rsa e", prvKey.key.rsaPrv.e, prvKey.key.rsaPrv.eLen, e, 3);

    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(pkey2, &prvKey) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPrv(pkey2, &prvKey) == CRYPT_SUCCESS);
    ASSERT_COMPARE("rsa e", prvKey.key.rsaPrv.e, prvKey.key.rsaPrv.eLen, e, 3);

    prvKey.key.rsaPrv.dP = prvDP;
    prvKey.key.rsaPrv.dPLen = sizeof(prvDP);
    prvKey.key.rsaPrv.dQ = prvDQ;
    prvKey.key.rsaPrv.dQLen = sizeof(prvDQ);
    prvKey.key.rsaPrv.qInv = oversizedQInv;
    prvKey.key.rsaPrv.qInvLen = sizeof(oversizedQInv);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey) == CRYPT_SUCCESS);
    memset(oversizedQInv, 0xff, sizeof(oversizedQInv));
    prvKey.key.rsaPrv.qInv = oversizedQInv;
    prvKey.key.rsaPrv.qInvLen = prvKey.key.rsaPrv.pLen + 1;
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(pkey2, &prvKey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_PADDING, &pad, sizeof(pad)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey2, CRYPT_CTRL_SET_RSA_PADDING, &pad, sizeof(pad)), CRYPT_SUCCESS);
    plaintext[sizeof(plaintext) - 1] = 2;
    ASSERT_EQ(CRYPT_EAL_PkeyEncrypt(pkey, plaintext, sizeof(plaintext), ciphertext, &ciphertextLen), CRYPT_SUCCESS);
    ASSERT_TRUE_AND_LOG("oversized qInv reaches Montgomery multiply",
        CRYPT_EAL_PkeyDecrypt(pkey2, ciphertext, ciphertextLen, decrypted, &decryptedLen) ==
        CRYPT_INVALID_ARG);
EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
    CRYPT_EAL_PkeyFreeCtx(pkey2);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_SET_PRV_API_TC002
 * @title  RSA CRYPT_EAL_PkeySetPrv: Specification test.
 * @precon Create the context(pkey) of the rsa algorithm.
 * @brief
 *    1. Call the CRYPT_EAL_PkeySetPrv method:
 *       (1) d = n, expected result 1
 *       (2) n less than 1024 bits, expected result 2
 *       (3) n greater than 16384 bits, expected result 2
 *       (4) d greater than 16384 bits, expected result 2
 *       (5) d greater than n, expected result 2
 *       (6) Min len success case, expected result 3
 *       (7) Max len success case, expected result 3
 * @expect
 *    1. CRYPT_RSA_ERR_INPUT_VALUE
 *    2. CRYPT_RSA_ERR_KEY_BITS
 *    3. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_SET_PRV_API_TC002(int isProvider)
{
    uint8_t prvD[2050];  // max rsa key len is 16384 bits, 16384/8 = 2048, 2050 > 2048
    uint8_t prvN[2050];  // max rsa key len is 16384 bits, 16384/8 = 2048, 2050 > 2048
    CRYPT_EAL_PkeyPrv prvKey = {0};

    memset(prvD, 0xff, sizeof(prvD));
    memset(prvN, 0xff, sizeof(prvN));
    SetRsaPrvKey(&prvKey, prvN, RSA_MIN_KEYLEN, prvD, RSA_MIN_KEYLEN);

    TestMemInit();

    CRYPT_EAL_PkeyCtx *pkey = NULL;
    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    ASSERT_TRUE_AND_LOG("d = n", CRYPT_EAL_PkeySetPrv(pkey, &prvKey) == CRYPT_RSA_ERR_INPUT_VALUE);

    prvKey.key.rsaPrv.nLen = RSA_MIN_KEYLEN - 1;
    ASSERT_TRUE_AND_LOG(" n len < d len", CRYPT_EAL_PkeySetPrv(pkey, &prvKey) == CRYPT_RSA_ERR_KEY_BITS);

    prvKey.key.rsaPrv.nLen = RSA_MAX_KEYLEN + 1;
    ASSERT_TRUE_AND_LOG("n greater than 16384 bits", CRYPT_EAL_PkeySetPrv(pkey, &prvKey) == CRYPT_RSA_ERR_KEY_BITS);

    prvKey.key.rsaPrv.nLen = RSA_MAX_KEYLEN;
    prvKey.key.rsaPrv.dLen = RSA_MAX_KEYLEN + 1;
    ASSERT_TRUE_AND_LOG("d greater than 16384 bits", CRYPT_EAL_PkeySetPrv(pkey, &prvKey) == CRYPT_RSA_ERR_KEY_BITS);

    prvKey.key.rsaPrv.nLen = RSA_MIN_KEYLEN;
    prvKey.key.rsaPrv.dLen = RSA_MIN_KEYLEN + 1;
    ASSERT_TRUE_AND_LOG("d greater than n", CRYPT_EAL_PkeySetPrv(pkey, &prvKey) == CRYPT_RSA_ERR_KEY_BITS);

    prvKey.key.rsaPrv.dLen = RSA_MIN_KEYLEN;
    prvD[0] = 0;
    ASSERT_TRUE_AND_LOG("Min len success case", CRYPT_EAL_PkeySetPrv(pkey, &prvKey) == CRYPT_SUCCESS);

    prvKey.key.rsaPrv.nLen = RSA_MAX_KEYLEN;
    prvKey.key.rsaPrv.dLen = RSA_MAX_KEYLEN;
    ASSERT_TRUE_AND_LOG("Max len success case", CRYPT_EAL_PkeySetPrv(pkey, &prvKey) == CRYPT_SUCCESS);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_SET_PUB_API_TC001
 * @title  RSA CRYPT_EAL_PkeyGetPub: Bad public key.
 * @precon Create the contexts of the rsa algorithm and set para:
 *         pkey1: Generate a key pair.
 *         pkey2: Set the public key..
 * @brief
 *    1. Call the CRYPT_EAL_PkeyGetPub method:
 *       (1) nLen > maxNLen, expected result 1
 *       (2) n is Null, expected result 2
 *       (3) n is 0, expected result 1
 *       (4) e is NULL, expected result 2
 *       (5) e is 0, expected result 3
 * @ex   pect
 *    1. CRYPT_RSA_ERR_KEY_BITS
 *    2. CRYPT_NULL_INPUT
 *    3. CRYPT_RSA_ERR_INPUT_VALUE
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_SET_PUB_API_TC001(int isProvider)
{
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    CRYPT_EAL_PkeyCtx *pkey2 = NULL;
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyPub pubKey;
    uint8_t pubE[600];
    uint8_t pubN[2500];
    SetRsaPara(&para, e, 3, 1024);
    SetRsaPubKey(&pubKey, pubN, 600, pubE, 600);

    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    pkey2 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL && pkey2 != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPara(pkey2, &para) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyGen(pkey) == CRYPT_SUCCESS);

    ASSERT_TRUE(CRYPT_EAL_PkeyGetPub(pkey, &pubKey) == CRYPT_SUCCESS);
    pubKey.key.rsaPub.nLen = 2049;
    ASSERT_TRUE_AND_LOG("nLen > maxNLen", CRYPT_EAL_PkeySetPub(pkey2, &pubKey) == CRYPT_RSA_ERR_KEY_BITS);

    pubKey.key.rsaPub.nLen = 600;  // 600 bytes > 1024 bits

    ASSERT_TRUE(CRYPT_EAL_PkeyGetPub(pkey, &pubKey) == CRYPT_SUCCESS);
    pubKey.key.rsaPub.n = NULL;
    ASSERT_TRUE_AND_LOG("n is Null", CRYPT_EAL_PkeySetPub(pkey2, &pubKey) == CRYPT_NULL_INPUT);

    pubKey.key.rsaPub.n = pubN;
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPub(pkey, &pubKey) == CRYPT_SUCCESS);
    memset(pubN, 0x00, sizeof(pubN));
    ASSERT_TRUE_AND_LOG("n is 0", CRYPT_EAL_PkeySetPub(pkey2, &pubKey) == CRYPT_RSA_ERR_KEY_BITS);

    ASSERT_TRUE(CRYPT_EAL_PkeyGetPub(pkey, &pubKey) == CRYPT_SUCCESS);
    pubKey.key.rsaPub.e = NULL;
    ASSERT_TRUE_AND_LOG("e is Null", CRYPT_EAL_PkeySetPub(pkey2, &pubKey) == CRYPT_NULL_INPUT);

    pubKey.key.rsaPub.e = pubE;
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPub(pkey, &pubKey) == CRYPT_SUCCESS);
    memset(pubE, 0x00, sizeof(pubE));
    ASSERT_TRUE_AND_LOG("e is 0", CRYPT_EAL_PkeySetPub(pkey2, &pubKey) == CRYPT_RSA_ERR_INPUT_VALUE);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
    CRYPT_EAL_PkeyFreeCtx(pkey2);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_SET_PUB_API_TC002
 * @title  RSA CRYPT_EAL_PkeySetPub: Specification test.
 * @precon Create the context(pkey) of the rsa algorithm.
 * @brief
 *    1. Call the CRYPT_EAL_PkeySetPub method:
 *       (1) e = n, expected result 1
 *       (2) nLen < 1024 bits, expected result 2
 *       (3) eLen > 16384 bits, expected result 2
 *       (3) nLen > 16384 bits, expected result 2
 *       (4) e > n, expected result 2
 *       (6) Min len success case, expected result 3
 *       (7) Max len success case, expected result 3
 *       (8) e = 1, expected result 1
 *       (9) n = 1, expected result 1
 * @expect
 *    1. CRYPT_RSA_ERR_INPUT_VALUE
 *    2. CRYPT_RSA_ERR_KEY_BITS
 *    3. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_SET_PUB_API_TC002(int isProvider)
{
    uint8_t pubE[2050];  // max rsa key len is 16384 bits, 16384/8 = 2048, 2050 > 2048
    uint8_t pubN[2050];  // max rsa key len is 16384 bits, 16384/8 = 2048, 2050 > 2048
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    CRYPT_EAL_PkeyPub pubKey = {0};

    SetRsaPubKey(&pubKey, pubN, RSA_MIN_KEYLEN, pubE, RSA_MIN_KEYLEN);

    TestMemInit();

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    memset(pubE, 0xff, sizeof(pubE));
    memset(pubN, 0xff, sizeof(pubN));
    ASSERT_TRUE_AND_LOG("e = n", CRYPT_EAL_PkeySetPub(pkey, &pubKey) == CRYPT_RSA_ERR_INPUT_VALUE);

    pubKey.key.rsaPub.nLen = RSA_MIN_KEYLEN - 1;
    ASSERT_TRUE_AND_LOG("n less than 1024 bits", CRYPT_EAL_PkeySetPub(pkey, &pubKey) == CRYPT_RSA_ERR_KEY_BITS);

    pubKey.key.rsaPub.nLen = RSA_MAX_KEYLEN;
    pubKey.key.rsaPub.eLen = RSA_MAX_KEYLEN + 1;
    ASSERT_TRUE_AND_LOG("e greater than 16384 bits", CRYPT_EAL_PkeySetPub(pkey, &pubKey) == CRYPT_RSA_ERR_KEY_BITS);

    pubKey.key.rsaPub.nLen = RSA_MAX_KEYLEN + 1;
    pubKey.key.rsaPub.eLen = RSA_MAX_KEYLEN;
    ASSERT_TRUE_AND_LOG("n greater than 16384 bits", CRYPT_EAL_PkeySetPub(pkey, &pubKey) == CRYPT_RSA_ERR_KEY_BITS);

    pubKey.key.rsaPub.nLen = RSA_MIN_KEYLEN;
    pubKey.key.rsaPub.eLen = RSA_MIN_KEYLEN + 1;
    ASSERT_TRUE_AND_LOG("e greater than n", CRYPT_EAL_PkeySetPub(pkey, &pubKey) == CRYPT_RSA_ERR_KEY_BITS);

    pubE[0] = 0;
    pubKey.key.rsaPub.eLen = RSA_MIN_KEYLEN;
    ASSERT_TRUE_AND_LOG("Min len success case", CRYPT_EAL_PkeySetPub(pkey, &pubKey) == CRYPT_SUCCESS);

    pubKey.key.rsaPub.nLen = RSA_MAX_KEYLEN;
    pubKey.key.rsaPub.eLen = RSA_MAX_KEYLEN;
    ASSERT_TRUE_AND_LOG("Max len failed case", CRYPT_EAL_PkeySetPub(pkey, &pubKey) == CRYPT_RSA_ERR_KEY_BITS);

    memset(pubE, 0, sizeof(pubE));
    ASSERT_TRUE_AND_LOG("e = 0", CRYPT_EAL_PkeySetPub(pkey, &pubKey) == CRYPT_RSA_ERR_INPUT_VALUE);

    pubE[RSA_MAX_KEYLEN - 1] = 1;
    ASSERT_TRUE_AND_LOG("e = 1", CRYPT_EAL_PkeySetPub(pkey, &pubKey) == CRYPT_RSA_ERR_INPUT_VALUE);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_ENC_API_TC001
 * @title  RSA CRYPT_EAL_PkeyEncrypt: Test the validity of input parameters.
 * @precon Create the context of the rsa algorithm:
 * @brief
 *    1. Call the CRYPT_EAL_PkeyEncrypt method without public key, expected result 1
 *    2. Set pubkey and call the CRYPT_EAL_PkeyEncrypt method, expected result 2
 *    3. Set the oaep paading mode, expected result 3
 *    4. Call the CRYPT_EAL_PkeyEncrypt method:
 *       (1) pkey = NULL, expected result 4
 *       (2) data = NULL, expected result 4
 *       (3) data != NULL, dataLen = 0, expected result 3
 *       (4) data != NULL dataLen > k - 2*hashLen - 2, expected result 5
 *       (5) out = NULL, expected result 4
 *       (6) outLen = NULL, expected result 4
 *       (7) outLen = 0, expected result 6
 * @expect
 *    1. CRYPT_RSA_NO_KEY_INFO
 *    2. CRYPT_RSA_PAD_NO_SET_ERROR
 *    3. CRYPT_SUCCESS
 *    4. CRYPT_NULL_INPUT
 *    5. CRYPT_RSA_ERR_ENC_BITS
 *    6. CRYPT_RSA_BUFF_LEN_NOT_ENOUGH
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_ENC_API_TC001(Hex *n, Hex *e, int hashId, Hex *in, int isProvider)
{
    uint8_t crypt[TMP_BUFF_LEN];
    uint32_t cryptLen = TMP_BUFF_LEN;
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    CRYPT_EAL_PkeyPub pubkey = {0};
    CRYPT_MD_AlgId mdId = hashId;
    BSL_Param oaepParam[3] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId), 0},
        BSL_PARAM_END};

    SetRsaPubKey(&pubkey, n->x, n->len, e->x, e->len);
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_CIPHER_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    ASSERT_EQ(CRYPT_EAL_PkeyEncrypt(pkey, in->x, in->len, crypt, &cryptLen), CRYPT_RSA_NO_KEY_INFO);

    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(pkey, &pubkey) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyEncrypt(pkey, in->x, in->len, crypt, &cryptLen) == CRYPT_RSA_PAD_NO_SET_ERROR);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_RSAES_OAEP, oaepParam, 0) == CRYPT_SUCCESS);

    ASSERT_TRUE(CRYPT_EAL_PkeyEncrypt(NULL, in->x, in->len, crypt, &cryptLen) == CRYPT_NULL_INPUT);
    ASSERT_TRUE(CRYPT_EAL_PkeyEncrypt(pkey, NULL, in->len, crypt, &cryptLen) == CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyEncrypt(pkey, in->x, 0, crypt, &cryptLen), CRYPT_SUCCESS);
    // inLen > k-2hashLen-2 , 87 = (128 - 2 * 20 - 2)
    ASSERT_TRUE(CRYPT_EAL_PkeyEncrypt(pkey, in->x, 87, crypt, &cryptLen) == CRYPT_RSA_ERR_ENC_BITS);
    ASSERT_TRUE(CRYPT_EAL_PkeyEncrypt(pkey, in->x, in->len, NULL, &cryptLen) == CRYPT_NULL_INPUT);
    ASSERT_TRUE(CRYPT_EAL_PkeyEncrypt(pkey, in->x, in->len, crypt, NULL) == CRYPT_NULL_INPUT);
    cryptLen = 0;
    ASSERT_TRUE(CRYPT_EAL_PkeyEncrypt(pkey, in->x, in->len, crypt, &cryptLen) == CRYPT_RSA_BUFF_LEN_NOT_ENOUGH);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_DEC_API_TC001
 * @title  RSA CRYPT_EAL_PkeyDecrypt: Test the validity of input parameters.
 * @precon Create the context of the rsa algorithm:
 * @brief
 *    1. Call the CRYPT_EAL_PkeyDecrypt method without private key, expected result 1
 *    2. Set private and call the CRYPT_EAL_PkeyDecrypt method, expected result 2
 *    3. Set the oaep paading mode, expected result 3
 *    4. Call the CRYPT_EAL_PkeyDecrypt method:
 *       (1) pkey = NULL, expected result 4
 *       (2) data = NULL, expected result 4
 *       (3) data != NULL, dataLen = 0, expected result 3
 *       (4) data != NULL, dataLen iis invalid , expected result 5
 *       (5) out = NULL, expected result 4
 *       (6) outLen = NULL, expected result 4
 *       (7) outLen = 0, expected result 6
 *       (8) outLen = 2049(invalid), expected result 6
 * @expect
 *    1. CRYPT_RSA_NO_KEY_INFO
 *    2. CRYPT_RSA_PAD_NO_SET_ERROR
 *    3. CRYPT_SUCCESS
 *    4. CRYPT_NULL_INPUT
 *    5. CRYPT_RSA_ERR_INPUT_VALUE
 *    6. CRYPT_RSA_ERR_INPUT_VALUE
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_DEC_API_TC001(Hex *n, Hex *d, int hashId, Hex *in, int isProvider)
{
    uint8_t crypt[TMP_BUFF_LEN];
    uint32_t cryptLen = TMP_BUFF_LEN;
    CRYPT_EAL_PkeyPrv prvkey = {0};
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    CRYPT_MD_AlgId mdId = hashId;
    uint8_t invalidIn[1025] = {0};
    BSL_Param oaepParam[3] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId), 0},
        BSL_PARAM_END};
    SetRsaPrvKey(&prvkey, n->x, n->len, d->x, d->len);

    TestMemInit();

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_CIPHER_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeyDecrypt(pkey, in->x, in->len, crypt, &cryptLen) == CRYPT_RSA_NO_KEY_INFO);

    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(pkey, &prvkey) == CRYPT_SUCCESS);
    uint32_t blindFlag = CRYPT_RSA_BLINDING;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_CLR_RSA_FLAG, &blindFlag, sizeof(blindFlag)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyDecrypt(pkey, in->x, in->len, crypt, &cryptLen), CRYPT_RSA_PAD_NO_SET_ERROR);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_RSAES_OAEP, oaepParam, 0) == CRYPT_SUCCESS);

    ASSERT_TRUE(CRYPT_EAL_PkeyDecrypt(NULL, in->x, in->len, crypt, &cryptLen) == CRYPT_NULL_INPUT);
    ASSERT_TRUE(CRYPT_EAL_PkeyDecrypt(pkey, NULL, in->len, crypt, &cryptLen) == CRYPT_NULL_INPUT);
    ASSERT_TRUE(CRYPT_EAL_PkeyDecrypt(pkey, in->x, 0, crypt, &cryptLen) == CRYPT_RSA_NOR_VERIFY_FAIL);
    const uint32_t invalidInLen = 1025;  // 1025: invalid data length
    ASSERT_EQ(CRYPT_EAL_PkeyDecrypt(pkey, invalidIn, invalidInLen, crypt, &cryptLen), CRYPT_RSA_ERR_INPUT_VALUE);
    ASSERT_TRUE(CRYPT_EAL_PkeyDecrypt(pkey, in->x, in->len, NULL, &cryptLen) == CRYPT_NULL_INPUT);
    ASSERT_TRUE(CRYPT_EAL_PkeyDecrypt(pkey, in->x, in->len, crypt, NULL) == CRYPT_NULL_INPUT);

    cryptLen = 0;
    ASSERT_TRUE(CRYPT_EAL_PkeyDecrypt(pkey, in->x, in->len, crypt, &cryptLen) == CRYPT_RSA_ERR_INPUT_VALUE);
    cryptLen = 2049;  // 2049 is an invalid data length.
    ASSERT_TRUE(CRYPT_EAL_PkeyDecrypt(pkey, in->x, in->len, crypt, &cryptLen) == CRYPT_RSA_NOR_VERIFY_FAIL);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_CTRL_API_TC001
 * @title  Rsa CRYPT_EAL_PkeyCtrl test.
 * @precon  Create the context of the rsa algorithm and set the private key(n, d).
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_CTRL_API_TC001(Hex *n, Hex *d, Hex *salt, int hashId, int isProvider)
{
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    CRYPT_EAL_PkeyPrv prvkey = {0};
    int32_t pssSaltLen = salt->len;
    CRYPT_MD_AlgId pssMdId = (CRYPT_MD_AlgId)hashId;
    CRYPT_MD_AlgId pssMgfId = (CRYPT_MD_AlgId)hashId;
    BSL_Param pssParam[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &pssMdId, sizeof(pssMdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &pssMgfId, sizeof(pssMgfId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &pssSaltLen, sizeof(pssSaltLen), 0},
        BSL_PARAM_END};
    int32_t pkcsv15 = hashId;
    uint8_t badSalt[2500];
    memset(badSalt, 'A', sizeof(badSalt));
    const uint32_t badSaltLen = 2500;  // 2500 is greater than the maximum length.

    SetRsaPrvKey(&prvkey, n->x, n->len, d->x, d->len);
    TestMemInit();
    CRYPT_RandRegist(STUB_ReplaceRandom);
    CRYPT_RandRegistEx(STUB_ReplaceRandomEx);

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(pkey, &prvkey), CRYPT_SUCCESS);

    // OAEP The parameter is a null pointer.
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_RSAES_OAEP, NULL, 0), CRYPT_NULL_INPUT);

    // PKCS1.5 The parameter is a null pointer.
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_RSAES_PKCSV15, NULL, sizeof(pkcsv15)), CRYPT_NULL_INPUT);
    // PKCS1.5 The parameter length is 0.
    ASSERT_EQ(
        CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_RSAES_PKCSV15, &pkcsv15, 0), CRYPT_RSA_SET_EMS_PKCSV15_LEN_ERROR);

    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PSS, NULL, 0), CRYPT_NULL_INPUT);

    /* PSS saltLen: - 1 - 2 - 3 0 are valid values, -4 is invalid. */
    pssSaltLen = -4;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), CRYPT_RSA_ERR_SALT_LEN);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_SALT, salt->x, salt->len), CRYPT_RSA_SET_SALT_NOT_PSS_ERROR);
    pssSaltLen = salt->len;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_SALT, badSalt, badSaltLen), CRYPT_RSA_ERR_SALT_LEN);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_SALT, salt->x, salt->len), CRYPT_SUCCESS);
    int32_t pad = CRYPT_EMSA_PKCSV15;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_PADDING, NULL, sizeof(pad)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_PADDING, &pad, 2), CRYPT_INVALID_ARG);
    pad = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_PADDING, &pad, sizeof(pad)), CRYPT_INVALID_ARG);
    pad = CRYPT_RSA_PADDINGMAX;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_PADDING, &pad, sizeof(pad)), CRYPT_INVALID_ARG);
    pad = CRYPT_EMSA_PKCSV15;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_PADDING, &pad, sizeof(pad)), CRYPT_SUCCESS);
    pad = CRYPT_RSA_NO_PAD;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_PADDING, &pad, sizeof(pad)), CRYPT_SUCCESS);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
    TestRandDeInit();
}

/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_CTRL_API_TC002
 * @title  Rsa CRYPT_EAL_PkeyCtrl test.
 * @precon  Create the context of the rsa algorithm, set the private key(n, d) and set the padding type to pss.
 * @brief
 *    1. Call the CRYPT_EAL_PkeyCtrl method:
 *       (1) opt = CRYPT_CTRL_GET_RSA_PADDING, val is null, expected result 1
 *       (2) opt = CRYPT_CTRL_GET_RSA_PADDING, expected result 2
 *       (3) opt = CRYPT_CTRL_GET_RSA_MD, val is null, expected result 3
 *       (4) opt = CRYPT_CTRL_GET_RSA_MD, expected result 4
 *       (5) opt = CRYPT_CTRL_GET_RSA_MGF, val is null, expected result 5
 *       (6) opt = CRYPT_CTRL_GET_RSA_MGF, expected result 6
 *       (7) opt = CRYPT_CTRL_GET_RSA_SALT, val is null, expected result 7
 *       (8) opt = CRYPT_CTRL_GET_RSA_SALT, expected result 8
 *       (9) opt = CRYPT_CTRL_CLR_RSA_FLAG, val is null, expected result 9
 *       (10) opt = CRYPT_CTRL_CLR_RSA_FLAG, expected result 10
 * @expect
 *    1. CRYPT_NULL_INPUT
 *    2. The return value is CRYPT_SUCCESS, and the output parameter(padType) value is pss.
 *    3. CRYPT_NULL_INPUT
 *    4. The return value is CRYPT_SUCCESS, and the output parameter(mdType) value is hashId.
 *    5. CRYPT_NULL_INPUT
 *    6. The return value is CRYPT_SUCCESS, and the output parameter(mgfId) value is hashId.
 *    7. CRYPT_NULL_INPUT
 *    8. The return value is CRYPT_SUCCESS, and the output parameter(saltLen) value is para.saltLen.
 *    9. CRYPT_NULL_INPUT
 *    10. CRYPT_SUCCESS.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_CTRL_API_TC002(Hex *n, Hex *d, int hashId, int isProvider)
{
    uint32_t flag = CRYPT_RSA_BLINDING;
    CRYPT_EAL_PkeyPrv prvkey = {0};
    int32_t pssSaltLen = 10;
    CRYPT_MD_AlgId pssMdId = (CRYPT_MD_AlgId)hashId;
    CRYPT_MD_AlgId pssMgfId = (CRYPT_MD_AlgId)hashId;
    BSL_Param pssParam[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &pssMdId, sizeof(pssMdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &pssMgfId, sizeof(pssMgfId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &pssSaltLen, sizeof(pssSaltLen), 0},
        BSL_PARAM_END};
    CRYPT_EAL_PkeyCtx *pkey = NULL;

    SetRsaPrvKey(&prvkey, n->x, n->len, d->x, d->len);

    TestMemInit();

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(pkey, &prvkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), CRYPT_SUCCESS);

    int32_t padType = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_RSA_PADDING, NULL, sizeof(padType)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_RSA_PADDING, &padType, sizeof(padType)), CRYPT_SUCCESS);
    ASSERT_EQ(padType, CRYPT_EMSA_PSS);

    int32_t mdType = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_RSA_MD, NULL, sizeof(mdType)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_RSA_MD, &mdType, sizeof(mdType)), CRYPT_SUCCESS);
    ASSERT_EQ(mdType, hashId);

    int32_t mgfId = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_RSA_MGF, NULL, sizeof(mgfId)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_RSA_MGF, &mgfId, sizeof(mgfId)), CRYPT_SUCCESS);
    ASSERT_EQ(mgfId, hashId);

    int32_t saltLen = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_RSA_SALTLEN, NULL, sizeof(saltLen)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_RSA_SALTLEN, &saltLen, sizeof(saltLen)), CRYPT_SUCCESS);
    ASSERT_EQ(saltLen, pssSaltLen);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_CLR_RSA_FLAG, NULL, sizeof(uint32_t)) == CRYPT_NULL_INPUT);
    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_CLR_RSA_FLAG, (void *)&flag, sizeof(uint32_t)) == CRYPT_SUCCESS);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_CTRL_API_TC003
 * @title  Rsa CRYPT_EAL_PkeyCtrl test.
 * @precon  Create the context of the rsa algorithm, set the private key(n, d) and set the different saltLen to pss.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_CTRL_API_TC003(Hex *n, Hex *d, int isProvider)
{
    CRYPT_EAL_PkeyPrv prvkey = {0};
    int32_t pssSaltLen = CRYPT_RSA_SALTLEN_TYPE_HASHLEN;
    CRYPT_MD_AlgId pssMdId = CRYPT_MD_SHA256;
    CRYPT_MD_AlgId pssMgfId = CRYPT_MD_SHA256;
    int32_t saltLen = 0;
    BSL_Param pssParam[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &pssMdId, sizeof(pssMdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &pssMgfId, sizeof(pssMgfId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &pssSaltLen, sizeof(pssSaltLen), 0},
        BSL_PARAM_END};
    CRYPT_EAL_PkeyCtx *pkey = NULL;

    SetRsaPrvKey(&prvkey, n->x, n->len, d->x, d->len);

    TestMemInit();

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(pkey, &prvkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_RSA_SALTLEN, &saltLen, sizeof(int32_t)), CRYPT_SUCCESS);
    ASSERT_EQ(saltLen, 32); // saltLen = MdSize(32)
    pssSaltLen = CRYPT_RSA_SALTLEN_TYPE_MAXLEN;
    pssParam[2].value = &pssSaltLen; // salt-len index = 2
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_RSA_SALTLEN, &saltLen, sizeof(int32_t)), CRYPT_SUCCESS);
    ASSERT_EQ(saltLen, CRYPT_EAL_PkeyGetKeyLen(pkey) - 32 - 2); // saltLen = keyBytes - MdSize(32) - 2
    pssSaltLen = CRYPT_RSA_SALTLEN_TYPE_AUTOLEN;
    pssParam[2].value = &pssSaltLen; // salt-len index = 2
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_RSA_SALTLEN, &saltLen, sizeof(int32_t)), CRYPT_SUCCESS);
    ASSERT_EQ(saltLen, CRYPT_EAL_PkeyGetKeyLen(pkey) - 32 - 2); // saltLen = keyBytes - MdSize(32) - 2
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

int Compare_PubKey(CRYPT_EAL_PkeyPub *pubKey1, CRYPT_EAL_PkeyPub *pubKey2)
{
    if (pubKey1->key.rsaPub.nLen != pubKey2->key.rsaPub.nLen || pubKey1->key.rsaPub.eLen != pubKey2->key.rsaPub.eLen) {
        return -1;  // -1 indicates failure
    }
    if (memcmp(pubKey1->key.rsaPub.n, pubKey2->key.rsaPub.n, pubKey1->key.rsaPub.nLen) != 0 ||
        memcmp(pubKey1->key.rsaPub.e, pubKey2->key.rsaPub.e, pubKey1->key.rsaPub.eLen) != 0) {
        return -1;  // -1 indicates failure
    }
    return 0;
}

int Compare_PrvKey(CRYPT_EAL_PkeyPrv *prvKey1, CRYPT_EAL_PkeyPrv *prvKey2)
{
    if (prvKey1->key.rsaPrv.dLen != prvKey2->key.rsaPrv.dLen || prvKey1->key.rsaPrv.nLen != prvKey2->key.rsaPrv.nLen ||
        prvKey1->key.rsaPrv.pLen != prvKey2->key.rsaPrv.pLen || prvKey1->key.rsaPrv.qLen != prvKey2->key.rsaPrv.qLen) {
        return -1;  // -1 indicates failure
    }
    if (memcmp(prvKey1->key.rsaPrv.d, prvKey2->key.rsaPrv.d, prvKey1->key.rsaPrv.dLen) != 0 ||
        memcmp(prvKey1->key.rsaPrv.n, prvKey2->key.rsaPrv.n, prvKey1->key.rsaPrv.nLen) != 0 ||
        memcmp(prvKey1->key.rsaPrv.p, prvKey2->key.rsaPrv.p, prvKey1->key.rsaPrv.pLen) != 0 ||
        memcmp(prvKey1->key.rsaPrv.q, prvKey2->key.rsaPrv.q, prvKey1->key.rsaPrv.qLen) != 0) {
        return -1;  // -1 indicates failure
    }
    return 0;
}

/**
 * @test   SDV_CRYPTO_RSA_SET_KEY_API_TC001
 * @title  Rsa: Set the public key and private key multiple times.
 * @precon Create the contexts of the rsa algorithm and:
 *         pkey1: Set paran and generate a key pair: test obtaining the key.
 *         pkey2: Test set keys, and verify that the public and private keys can exist at the same time.
 * @brief
 *    1. pkey1: Get public key and get private key, expected result 1
 *    2. pkey2:
 *       (1) Set public key and set private key, expected result 1
 *       (2) Get public key, get private key and check private key, expected result 2
 *       (3) Set private key and set public key, expected result 3
 *       (4) Get private key, get public key and check public key, expected result 4
 * @expect
 *    1. CRYPT_SUCCESS
 *    2. The obtained private key is equal to the set private key.
 *    3. CRYPT_SUCCESS
 *    4. The obtained public key is equal to the set public key.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_SET_KEY_API_TC001(int isProvider)
{
    uint8_t e[] = {1, 0, 1};
    uint8_t pubE[600];
    uint8_t pubN[600];
    uint8_t prvD[600];
    uint8_t prvN[600];
    uint8_t prvP[600];
    uint8_t prvQ[600];
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyPub pubKey = {0};
    CRYPT_EAL_PkeyPrv prvKey = {0};

    SetRsaPubKey(&pubKey, pubE, 600, pubN, 600);  // 600 bytes > 1024 bits
    SetRsaPrvKey(&prvKey, prvN, 600, prvD, 600);
    prvKey.key.rsaPrv.p = prvP;
    prvKey.key.rsaPrv.pLen = 600;
    prvKey.key.rsaPrv.q = prvQ;
    prvKey.key.rsaPrv.qLen = 600;
    SetRsaPara(&para, e, 3, 1024);

    TestMemInit();
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkey1 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default",
        isProvider);
    CRYPT_EAL_PkeyCtx *pkey2 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default",
        isProvider);
    ASSERT_TRUE(pkey1 != NULL && pkey2 != NULL);

    /* pkey1 */
    /* Generate a key pair. */
    ASSERT_TRUE(CRYPT_EAL_PkeySetPara(pkey1, &para) == CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey1), CRYPT_SUCCESS);

    /* Get keys. */
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey1, &pubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey1, &prvKey), CRYPT_SUCCESS);

    /* pkey2 */
    /* Set public key and set private key. */
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pkey2, &pubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(pkey2, &prvKey), CRYPT_SUCCESS);

    /* Get public key, get private key and check private key.*/
    SetRsaPubKey(&pubKey, pubE, 600, pubN, 600);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey2, &pubKey), CRYPT_SUCCESS);
    SetRsaPrvKey(&prvKey, prvN, 600, prvD, 600);
    prvKey.key.rsaPrv.p = prvP;
    prvKey.key.rsaPrv.pLen = 600;
    prvKey.key.rsaPrv.q = prvQ;
    prvKey.key.rsaPrv.qLen = 600;
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey2, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(Compare_PrvKey(&prvKey, &prvKey), 0);

    /* Set private key and set public key. */
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey2, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pkey2, &pubKey), CRYPT_SUCCESS);
    /* Get private key, get public key and check public key.*/
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey2, &prvKey), CRYPT_SUCCESS);
    SetRsaPubKey(&pubKey, pubE, 600, pubN, 600);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey2, &pubKey), CRYPT_SUCCESS);
    ASSERT_EQ(Compare_PubKey(&pubKey, &pubKey), 0);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey1);
    CRYPT_EAL_PkeyFreeCtx(pkey2);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_DUP_CTX_API_TC001
 * @title  RSA CRYPT_EAL_PkeyDupCtx test.
 * @precon Create the contexts of the rsa algorithm, set para and generate a key pair.
 * @brief
 *    1. Call the CRYPT_EAL_PkeyDupCtx mehod to dup rsa, expected result 1
 * @expect
 *    1. Success.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_DUP_CTX_API_TC001(Hex *e, int bits, int isProvider)
{
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyCtx *newPkey = NULL;
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    SetRsaPara(&para, e->x, e->len, bits);
#if defined(HITLS_CRYPTO_RSA_EMSA_PKCSV15) && defined(HITLS_CRYPTO_RSA_SIGN) && defined(HITLS_CRYPTO_RSA_VERIFY)
    uint8_t *sign = malloc(bits / 8);
    ASSERT_TRUE(sign != NULL);
    uint32_t signLen = bits / 8;
    char *data = "Hello, openHiTLS";
    uint32_t dataLen = strlen(data);
    int32_t pkcsv15 = CRYPT_MD_SHA224;
#endif
    TestMemInit();
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);

    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), 0);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    CRYPT_RSA_Ctx *rsaCtx = (CRYPT_RSA_Ctx *)pkey->key;
    ASSERT_TRUE(rsaCtx != NULL);

    newPkey = CRYPT_EAL_PkeyDupCtx(pkey);
    ASSERT_TRUE(newPkey != NULL);
    ASSERT_EQ(newPkey->references.count, 1);
    CRYPT_RSA_Ctx *rsaCtx2 = (CRYPT_RSA_Ctx *)newPkey->key;
    ASSERT_TRUE(rsaCtx2 != NULL);

    ASSERT_COMPARE("rsa compare n",
        rsaCtx->prvKey->n->data,
        rsaCtx->prvKey->n->size * sizeof(BN_UINT),
        rsaCtx2->prvKey->n->data,
        rsaCtx2->prvKey->n->size * sizeof(BN_UINT));

    ASSERT_COMPARE("rsa compare d",
        rsaCtx->prvKey->d->data,
        rsaCtx->prvKey->d->size * sizeof(BN_UINT),
        rsaCtx2->prvKey->d->data,
        rsaCtx2->prvKey->d->size * sizeof(BN_UINT));

#if defined(HITLS_CRYPTO_RSA_EMSA_PKCSV15) && defined(HITLS_CRYPTO_RSA_SIGN) && defined(HITLS_CRYPTO_RSA_VERIFY)
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(newPkey, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySign(newPkey, CRYPT_MD_SHA224, (uint8_t *)data, dataLen, sign, &signLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(newPkey, CRYPT_MD_SHA224, (uint8_t *)data, dataLen, sign, signLen), CRYPT_SUCCESS);
#endif

EXIT:
#if defined(HITLS_CRYPTO_RSA_EMSA_PKCSV15) && defined(HITLS_CRYPTO_RSA_SIGN) && defined(HITLS_CRYPTO_RSA_VERIFY)
    BSL_SAL_FREE(sign);
#endif
    CRYPT_EAL_PkeyFreeCtx(pkey);
    CRYPT_EAL_PkeyFreeCtx(newPkey);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_CMP_API_TC001
 * @title  RSA: CRYPT_EAL_PkeyCmp invalid parameter test.
 * @precon para id and public key.
 * @brief
 *    1. Create the contexts(ctx1, ctx2) of the rsa algorithm, expected result 1
 *    2. Call the CRYPT_EAL_PkeyCmp to compare ctx1 and ctx2, expected result 2
 *    3. Set public key for ctx1, expected result 3
 *    4. Call the CRYPT_EAL_PkeyCmp to compare ctx1 and ctx2, expected result 4
 *    5. Set different public key for ctx2, expected result 5
 *    6. Call the CRYPT_EAL_PkeyCmp to compare ctx1 and ctx2, expected result 6
 * @expect
 *    1. Success, and contexts are not NULL.
 *    2. CRYPT_RSA_NO_KEY_INFO
 *    3. CRYPT_SUCCESS
 *    4. CRYPT_RSA_NO_KEY_INFO
 *    5. CRYPT_SUCCESS
 *    6. CRYPT_RSA_PUBKEY_NOT_EQUAL
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_CMP_API_TC001(Hex *n, Hex *e, int isProvider)
{
    uint8_t tmpE[] = {1, 0, 1};
    CRYPT_EAL_PkeyPub pub = {0};
    SetRsaPubKey(&pub, n->x, n->len, e->x, e->len);

    TestMemInit();
    CRYPT_EAL_PkeyCtx *ctx1 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default",
        isProvider);
    CRYPT_EAL_PkeyCtx *ctx2 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default",
        isProvider);
    ASSERT_TRUE(ctx1 != NULL && ctx2 != NULL);

    ASSERT_EQ(CRYPT_EAL_PkeyCmp(ctx1, ctx2), CRYPT_RSA_NO_KEY_INFO);  // no key

    ASSERT_EQ(CRYPT_EAL_PkeySetPub(ctx1, &pub), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCmp(ctx1, ctx2), CRYPT_RSA_NO_KEY_INFO);  // ctx2 no pubkey

    SetRsaPubKey(&pub, n->x, n->len, tmpE, 3);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(ctx2, &pub), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCmp(ctx1, ctx2), CRYPT_RSA_PUBKEY_NOT_EQUAL);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx1);
    CRYPT_EAL_PkeyFreeCtx(ctx2);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_CMP_API_TC002
 * @title  RSA compare test.
 * @precon Create the contexts(ctx1, ctx2) of the rsa algorithm, expected result 1

 * @brief
 *    1. Create the contexts(ctx1, ctx2) of the rsa algorithm, expected result 1
 *    2. Call the CRYPT_EAL_PkeyCmp to compare ctx1 and ctx2, expected result 2
 *    3. Set public key for ctx1, expected result 3
 *    4. Call the CRYPT_EAL_PkeyCmp to compare ctx1 and ctx2, expected result 4
 *    5. Set public key for ctx2, expected result 5
 *    6. Call the CRYPT_EAL_PkeyCmp to compare ctx1 and ctx2, expected result 5
 *    7. Set private key for ctx1, expected result 5
 *    8. Call the CRYPT_EAL_PkeyCmp to compare ctx1 and ctx2, expected result 5
 *    12. Call the CRYPT_EAL_PkeyCmp to compare ctx2 and ctx1, expected result 5
 * @expect
 *    1. Success, and contexts are not NULL.
 *    2. CRYPT_RSA_NO_KEY_INFO
 *    3. CRYPT_SUCCESS
 *    4. CRYPT_SUCCESS
 *    5. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_CMP_API_TC002(int isProvider)
{
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    SetRsaPara(&para, e, 3, 1024);
    CRYPT_EAL_PkeyCtx *pkey1 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default",
        isProvider);
    CRYPT_EAL_PkeyCtx *pkey2 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default",
        isProvider);
    ASSERT_TRUE(pkey1 != NULL);
    ASSERT_TRUE(pkey2 != NULL);

    uint8_t pubN[600];
    uint8_t pubE[600];
    uint8_t prvN[600];
    uint8_t prvD[600];

    CRYPT_EAL_PkeyPub pub = {0};
    CRYPT_EAL_PkeyPrv prv = {0};
    SetRsaPubKey(&pub, pubN, 600, pubE, 600);
    SetRsaPrvKey(&prv, prvN, 600, prvD, 600);

    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey1, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey1), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey1, &pub), CRYPT_SUCCESS);
    // pkey2 has no pubkey
    ASSERT_EQ(CRYPT_EAL_PkeyCmp(pkey1, pkey2), CRYPT_RSA_NO_KEY_INFO);

    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pkey2, &pub), CRYPT_SUCCESS);
    // pkey1 has pubkey + prv, pkey2 has pubkey
    ASSERT_EQ(CRYPT_EAL_PkeyCmp(pkey1, pkey2), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCmp(pkey2, pkey1), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey1, &prv), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(pkey1, &prv), CRYPT_SUCCESS);
    // pkey1 has prv, pkey2 has pubkey
    ASSERT_EQ(CRYPT_EAL_PkeyCmp(pkey1, pkey2), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCmp(pkey2, pkey1), CRYPT_SUCCESS);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey1);
    CRYPT_EAL_PkeyFreeCtx(pkey2);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_GET_SECURITY_BITS_FUNC_TC001
 * @title  RSA CRYPT_EAL_PkeyGetSecurityBits test.
 * @precon nan
 * @brief
 *    1. Create the context of the rsa algorithm, expected result 1
 *    2. Set public key, expected result 2
 *    3. Call the CRYPT_EAL_PkeyVerify method and the parameter is correct, expected result 3
 * @expect
 *    1. Success, and the context is not null.
 *    2. CRYPT_SUCCESS
 *    3. The return value is not 0.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_GET_SECURITY_BITS_FUNC_TC001(Hex *n, Hex *e, int securityBits, int isProvider)
{
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    CRYPT_EAL_PkeyPub pub = {0};
    SetRsaPubKey(&pub, n->x, n->len, e->x, e->len);

    TestMemInit();

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pkey, &pub), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGetSecurityBits(pkey), securityBits);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

#define RSA_TEST_REFERENCE_COUNT 10000
static void *RsaTestAtomic(void *arg)
{
    CRYPT_EAL_PkeyCtx *pkey = (CRYPT_EAL_PkeyCtx *)arg;
    int ref = 0;
    for (int i = 0; i < RSA_TEST_REFERENCE_COUNT; i++) {
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_UP_REFERENCES, &ref, sizeof(int)), CRYPT_SUCCESS);
        CRYPT_RSA_Ctx *ctx = (CRYPT_RSA_Ctx *)pkey->key;
        ASSERT_EQ(CRYPT_RSA_GetBits(ctx), 2048);  // RSA2048
        CRYPT_RSA_FreeCtx(ctx);
    }
EXIT:
    return NULL;
}

/* The provider and the error stack already own locks when this test registers its callbacks.
 * Both newly allocated and pre-existing handles must use the platform's lock representation. */
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_LOCK)
#include "sal_lockimpl.h"
#define RsaTestRWLockNew SAL_RwLockNew
#define RsaTestRWLockFree SAL_RwLockFree
#define RsaTestRWLockReadLock SAL_RwReadLock
#define RsaTestRWLockWriteLock SAL_RwWriteLock
#define RsaTestRWLockUnlock SAL_RwUnlock
#define RsaTestGetId SAL_GetThreadId
#else
static int32_t RsaTestRWLockNew(BSL_SAL_ThreadLockHandle *lock)
{
    pthread_rwlock_t *newLock;
    newLock = (pthread_rwlock_t *)BSL_SAL_Malloc(sizeof(pthread_rwlock_t));
    if (newLock == NULL) {
        return BSL_MALLOC_FAIL;
    }
    if (pthread_rwlock_init(newLock, NULL) != 0) {
        return BSL_SAL_ERR_UNKNOWN;
    }
    *lock = newLock;
    return BSL_SUCCESS;
}

static void RsaTestRWLockFree(BSL_SAL_ThreadLockHandle lock)
{
    pthread_rwlock_destroy((pthread_rwlock_t *)lock);
    BSL_SAL_FREE(lock);
}

static int32_t RsaTestRWLockReadLock(BSL_SAL_ThreadLockHandle lock)
{
    if (lock == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }
    if (pthread_rwlock_rdlock((pthread_rwlock_t *)lock) != 0) {
        return BSL_SAL_ERR_UNKNOWN;
    }
    return BSL_SUCCESS;
}

static int32_t RsaTestRWLockWriteLock(BSL_SAL_ThreadLockHandle lock)
{
    if (lock == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }
    if (pthread_rwlock_wrlock((pthread_rwlock_t *)lock) != 0) {
        return BSL_SAL_ERR_UNKNOWN;
    }
    return BSL_SUCCESS;
}

static int32_t RsaTestRWLockUnlock(BSL_SAL_ThreadLockHandle lock)
{
    if (lock == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }
    if (pthread_rwlock_unlock((pthread_rwlock_t *)lock) != 0) {
        return BSL_SAL_ERR_UNKNOWN;
    }
    return BSL_SUCCESS;
}

static uint64_t RsaTestGetId(void)
{
    return (uint64_t)pthread_self();
}

#endif

/**
 * @test   SDV_CRYPTO_RSA_REFERENCES_API_TC001
 * @title  Multi-threaded reference counting test.
 * @precon Create the context of the rsa algorithm, set the private key(n, d).
 * @brief
 *    1. Create multiple threads to use ctx at the same time.
 *    2. Check whether the CTX is finally released.
 * @expect
 *    1. The reference counting is as expected.
 *    2. The memory is released successfully, and no memory leakage occurs.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_REFERENCES_API_TC001(Hex *n, Hex *d, int isProvider)
{
    BSL_ERR_Init();
    pthread_t pid1;
    pthread_t pid2;
    CRYPT_EAL_PkeyPrv prvkey = {0};
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    CRYPT_EAL_PkeyCtx *pkey1 = NULL;
    CRYPT_EAL_PkeyCtx *pkey2 = NULL;

    SetRsaPrvKey(&prvkey, n->x, n->len, d->x, d->len);

    TestMemInit();
    ASSERT_TRUE(BSL_SAL_CallBack_Ctrl(BSL_SAL_THREAD_LOCK_NEW_CB_FUNC, RsaTestRWLockNew) == BSL_SUCCESS);
    ASSERT_TRUE(BSL_SAL_CallBack_Ctrl(BSL_SAL_THREAD_LOCK_FREE_CB_FUNC, RsaTestRWLockFree) == BSL_SUCCESS);
    ASSERT_TRUE(BSL_SAL_CallBack_Ctrl(BSL_SAL_THREAD_LOCK_READ_LOCK_CB_FUNC, RsaTestRWLockReadLock) == BSL_SUCCESS);
    ASSERT_TRUE(BSL_SAL_CallBack_Ctrl(BSL_SAL_THREAD_LOCK_WRITE_LOCK_CB_FUNC, RsaTestRWLockWriteLock) == BSL_SUCCESS);
    ASSERT_TRUE(BSL_SAL_CallBack_Ctrl(BSL_SAL_THREAD_LOCK_UNLOCK_CB_FUNC, RsaTestRWLockUnlock) == BSL_SUCCESS);
    ASSERT_TRUE(BSL_SAL_CallBack_Ctrl(BSL_SAL_THREAD_GET_ID_CB_FUNC, RsaTestGetId) == BSL_SUCCESS);

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(pkey->references.count, 1);

    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(pkey, &prvkey) == CRYPT_SUCCESS);

    pkey1 = pkey;
    ASSERT_TRUE(CRYPT_EAL_PkeyUpRef(pkey1) == CRYPT_SUCCESS);

    pkey2 = pkey;
    ASSERT_TRUE(CRYPT_EAL_PkeyUpRef(pkey2) == CRYPT_SUCCESS);
    ASSERT_EQ(pkey->references.count, 3);  // The pkey is referenced three times.

    pthread_create(&pid1, NULL, RsaTestAtomic, (void *)pkey1);
    pthread_create(&pid2, NULL, RsaTestAtomic, (void *)pkey2);

    pthread_join(pid1, NULL);  // Wait for all child threads to end.
    pthread_join(pid2, NULL);

    CRYPT_EAL_PkeyFreeCtx(pkey1);
    CRYPT_EAL_PkeyFreeCtx(pkey2);
    ASSERT_EQ(pkey->references.count, 1);
    CRYPT_RSA_Ctx *ctx = (CRYPT_RSA_Ctx *)pkey->key;
    ASSERT_EQ(ctx->references.count, 1);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_GET_KEY_BITS_FUNC_TC001
 * @title  RSA: get key bits.
 * @brief
 *    1. Create a context of the RSA algorithm, expected result 1
 *    2. Get key bits, expected result 2
 * @expect
 *    1. Success, and context is not NULL.
 *    2. Equal to keyBits.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_GET_KEY_BITS_FUNC_TC001(int id, int keyBits, int isProvider)
{
    uint8_t e3[] = {1, 0, 1};

    CRYPT_EAL_PkeyPara para = {0};

    para.id = id;
    para.para.rsaPara.e = e3;
    para.para.rsaPara.eLen = 3;    // 3 is valid.
    para.para.rsaPara.bits = 1024; // 1024 is valid.

    CRYPT_EAL_PkeyCtx *pkey = TestPkeyNewCtx(NULL, id, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_TRUE_AND_LOG("1k key", CRYPT_EAL_PkeySetPara(pkey, &para) == 0);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetKeyBits(pkey) == (uint32_t)keyBits);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

static int32_t STUB_Gcd(BN_BigNum *r, const BN_BigNum *a, const BN_BigNum *b, BN_Optimizer *opt)
{
    (void)a;
    (void)b;
    (void)opt;
    BN_BigNum *val = BN_Create(1);
    val->data[0] = 2;
    val->sign = false;
    BN_Copy(r, val);
    BN_Destroy(val);
    return CRYPT_SUCCESS;
}

/**
 * @test   SDV_CRYPTO_RSA_NOR_KEYGEN_FAIL_TC001
 * @title  RSA: Normal Key Generation Failure Test
 * @brief
 *    1. Create a context of the RSA algorithm, expected result 1
 *    2. Generate a key pair, expected result 2
 * @expect
 *    1. CRYPT_SUCCESS
 *    2. CRYPT_RSA_NOR_KEYGEN_FAIL
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_NOR_KEYGEN_FAIL_TC001(int isProvider)
{
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    SetRsaPara(&para, e, 3, 1024);
    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);
    STUB_REPLACE(BN_Gcd, STUB_Gcd);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_RSA_NOR_KEYGEN_FAIL);
    STUB_RESTORE(BSL_SAL_Malloc);
    STUB_RESTORE(BN_Gcd);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
    STUB_RESTORE(BSL_SAL_Malloc);
    STUB_RESTORE(BN_Gcd);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_SEED_KEYGEN_TC001
 * @title  RSA: Deterministic Seed Key Generation Test
 * @precon Two RSA key generation contexts with the same seed value
 * @brief
 *    1. Create two RSA key pairs using the seed.
 *    2. Compare if the two key pairs are identical.
 *    3. Compare if the p and q of the two key pairs meet expectations.
 * @expect
 *    1. CRYPT_SUCCESS
 *    2. The two key pairs are identical.
 *    3. The p and q of the two key pairs meet expectations.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_SEED_KEYGEN_TC001(Hex *xp, Hex *xp1, Hex *xp2, Hex *xq, Hex *xq1, Hex *xq2,
    Hex *p, Hex *q, int isProvider)
{
#ifdef HITLS_CRYPTO_ACVP_TESTS
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    uint8_t e[] = {1, 0, 1};
    uint32_t bits = 1024;

    uint8_t prvD1[600];
    uint8_t prvN1[600];
    uint8_t prvP1[600];
    uint8_t prvQ1[600];
    uint8_t prvD2[600];
    uint8_t prvN2[600];
    uint8_t prvP2[600];
    uint8_t prvQ2[600];

    // Initialize two key contexts
    CRYPT_EAL_PkeyCtx *pkey1 = NULL;
    CRYPT_EAL_PkeyCtx *pkey2 = NULL;

    // Initialize two identical parameter structures
    BSL_Param param[] = {
        {CRYPT_PARAM_RSA_E, BSL_PARAM_TYPE_OCTETS, e, 3, 0},
        {CRYPT_PARAM_RSA_BITS, BSL_PARAM_TYPE_UINT32, &bits, sizeof(bits), 0},
        {CRYPT_PARAM_RSA_XP, BSL_PARAM_TYPE_OCTETS, xp->x, xp->len, 0},
        {CRYPT_PARAM_RSA_XP1, BSL_PARAM_TYPE_OCTETS, xp1->x, xp1->len, 0},
        {CRYPT_PARAM_RSA_XP2, BSL_PARAM_TYPE_OCTETS, xp2->x, xp2->len, 0},
        {CRYPT_PARAM_RSA_XQ, BSL_PARAM_TYPE_OCTETS, xq->x, xq->len, 0},
        {CRYPT_PARAM_RSA_XQ1, BSL_PARAM_TYPE_OCTETS, xq1->x, xq1->len, 0},
        {CRYPT_PARAM_RSA_XQ2, BSL_PARAM_TYPE_OCTETS, xq2->x, xq2->len, 0},
        BSL_PARAM_END
    };

    // Create the first context and generate the key
    pkey1 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey1 != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaEx(pkey1, param), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey1), CRYPT_SUCCESS);

    // Create the second context and generate the key
    pkey2 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey2 != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaEx(pkey2, param), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey2), CRYPT_SUCCESS);

    // Get private keys
    CRYPT_EAL_PkeyPrv prvKey1 = {0};
    CRYPT_EAL_PkeyPrv prvKey2 = {0};

    SetRsaPrvKey(&prvKey1, prvN1, sizeof(prvN1), prvD1, sizeof(prvD1));
    SetRsaPrvKey(&prvKey2, prvN2, sizeof(prvN2), prvD2, sizeof(prvD2));

    prvKey1.key.rsaPrv.p = prvP1;
    prvKey1.key.rsaPrv.pLen = sizeof(prvP1);
    prvKey1.key.rsaPrv.q = prvQ1;
    prvKey1.key.rsaPrv.qLen = sizeof(prvQ1);
    prvKey2.key.rsaPrv.p = prvP2;
    prvKey2.key.rsaPrv.pLen = sizeof(prvP2);
    prvKey2.key.rsaPrv.q = prvQ2;
    prvKey2.key.rsaPrv.qLen = sizeof(prvQ2);

    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey1, &prvKey1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey2, &prvKey2), CRYPT_SUCCESS);

    // Verify if the two keys are identical
    ASSERT_EQ(Compare_PrvKey(&prvKey1, &prvKey2), 0);

    // Verify if p and q are as expected
    ASSERT_EQ(memcmp(prvKey1.key.rsaPrv.p, p->x, p->len), 0);
    ASSERT_EQ(memcmp(prvKey1.key.rsaPrv.q, q->x, q->len), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey1);
    CRYPT_EAL_PkeyFreeCtx(pkey2);
#else
    (void)xp;
    (void)xp1;
    (void)xp2;
    (void)xq;
    (void)xq1;
    (void)xq2;
    (void)p;
    (void)q;
    (void)isProvider;
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_CHECK_KEYPAIR_INVALID_TC001
 * @brief
 *   invalid input test and no p, q check
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_CHECK_KEYPAIR_INVALID_TC001(Hex *n, Hex *d, int isProvider)
{
#if !defined(HITLS_CRYPTO_RSA_CHECK)
    (void)n;
    (void)d;
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    CRYPT_EAL_PkeyPub pubKey = {0};
    CRYPT_EAL_PkeyPrv prvKey = {0};

    CRYPT_EAL_PkeyCtx *pkey1 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        "provider=default", isProvider);
    CRYPT_EAL_PkeyCtx *pkey2 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        "provider=default", isProvider);
    ASSERT_TRUE(pkey1 != NULL);
    ASSERT_TRUE(pkey2 != NULL);

    SetRsaPrvKey(&prvKey, n->x, n->len, d->x, d->len);
    SetRsaPubKey(&pubKey, n->x, n->len, e, 3);

    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(NULL, pkey1), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pkey1, NULL), CRYPT_NULL_INPUT);

    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pkey1, &pubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(pkey2, &prvKey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pkey2, pkey2), CRYPT_RSA_ERR_NO_PUBKEY_INFO);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pkey1, pkey1), CRYPT_RSA_ERR_NO_PRVKEY_INFO);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pkey1, pkey2), CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE); // recover p q failed.

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey1);
    CRYPT_EAL_PkeyFreeCtx(pkey2);
    TestRandDeInit();
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_CHECK_KEYPAIR_TC001
 * @brief
 *   Create a RSA key pairs to check the key pair consistency and prv key, check crt param.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_CHECK_KEYPAIR_TC001(int bits, int isProvider)
{
#if !defined(HITLS_CRYPTO_RSA_CHECK)
    (void)bits;
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    SetRsaPara(&para, e, 3, bits);  // Valid parameters: elen = 3
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    CRYPT_EAL_PkeyCtx *pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS); // check ctr
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pkey, pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
    TestRandDeInit();
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_CHECK_KEYPAIR_TC002
 * @brief
 *   check p, q mode in rsa key pair. including right vector and wrong vector.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_CHECK_KEYPAIR_TC002(Hex *p, Hex *q, Hex *n, Hex *d, int isProvider, int expect)
{
#if !defined(HITLS_CRYPTO_RSA_CHECK)
    (void)p;
    (void)q;
    (void)n;
    (void)d;
    (void)isProvider;
    (void)expect;
    SKIP_TEST();
#else
    TestMemInit();
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPub pubKey = {0};
    CRYPT_EAL_PkeyPrv prvKey = {0};
    int expectRet = expect == 0 ? CRYPT_SUCCESS : CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE;

    CRYPT_EAL_PkeyCtx *pkey1 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        "provider=default", isProvider);
    CRYPT_EAL_PkeyCtx *pkey2 = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        "provider=default", isProvider);
    ASSERT_TRUE(pkey1 != NULL);
    ASSERT_TRUE(pkey2 != NULL);
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    SetRsaPrvKey(&prvKey, n->x, n->len, d->x, d->len);
    prvKey.key.rsaPrv.p = p->x;
    prvKey.key.rsaPrv.pLen = p->len;
    prvKey.key.rsaPrv.q = q->x;
    prvKey.key.rsaPrv.qLen = q->len;
    SetRsaPubKey(&pubKey, n->x, n->len, e, 3);

    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pkey1, &pubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(pkey2, &prvKey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pkey1, pkey2), expectRet);

    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey2), CRYPT_SUCCESS);
    if (expectRet == CRYPT_SUCCESS) {
        ASSERT_TRUE(TestIsErrStackEmpty());
    }

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey1);
    CRYPT_EAL_PkeyFreeCtx(pkey2);
    TestRandDeInit();
#endif
}

/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_CHECK_KEYPAIR_TC003
 * @brief
 *   Create a RSA key pairs to check the key pair consistency and prv key, check recover p q.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_CHECK_KEYPAIR_TC003(int bits, int isProvider)
{
#if !defined(HITLS_CRYPTO_RSA_CHECK)
    (void)bits;
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyPub pubKey = {0};
    CRYPT_EAL_PkeyPrv prvKey = {0};

    SetRsaPara(&para, e, 3, bits);  // Valid parameters: elen = 3
    TestMemInit();
    uint8_t pubE[600];
    uint8_t pubN[600];
    uint8_t pubD[600];

    SetRsaPubKey(&pubKey, pubN, 600, pubE, 600);
    SetRsaPrvKey(&prvKey, pubN, 600, pubD, 600);

    CRYPT_EAL_PkeyCtx *pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        "provider=default", isProvider);
    CRYPT_EAL_PkeyCtx *pubCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        "provider=default", isProvider);
    CRYPT_EAL_PkeyCtx *prvCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        "provider=default", isProvider);

    ASSERT_TRUE(pkey != NULL);
    ASSERT_TRUE(pubCtx != NULL);
    ASSERT_TRUE(prvCtx != NULL);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_SUCCESS);

    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey, &pubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pubCtx, &pubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
    CRYPT_EAL_PkeyFreeCtx(pubCtx);
    CRYPT_EAL_PkeyFreeCtx(prvCtx);
    TestRandDeInit();
#endif
}

/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_CHECK_KEYPAIR_TC004
 * @title  RSA: Deterministic Seed Key Generation Test
 * @precon Two RSA key generation contexts with the same seed value
 * @brief
 *    1. Create two RSA key pairs using the seed.
 *    2. Compare if the two key pairs are identical.
 *    3. Compare if the p and q of the two key pairs meet expectations.
 * @expect
 *    1. CRYPT_SUCCESS
 *    2. The two key pairs are identical.
 *    3. The p and q of the two key pairs meet expectations.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_CHECK_KEYPAIR_TC004(int bits, int isProvider)
{
#if !defined(HITLS_CRYPTO_RSA_CHECK)
    (void)bits;
    (void)isProvider;
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_EAL_PkeyPub pubKey = {0};
    CRYPT_EAL_PkeyPrv prvKey = {0};
    CRYPT_EAL_PkeyPara para = {0};

    uint8_t e[] = {1, 0, 1};
    uint8_t prvD[600];
    uint8_t prvP[600];
    uint8_t prvQ[600];
    uint8_t prvN[600];
    uint8_t prvDp[600];
    uint8_t prvDq[600];
    uint8_t prvQInv[600];
    uint8_t wrong[600] = {1};
    SetRsaPara(&para, e, 3, bits);  // Valid parameters: elen = 3
    prvKey.id = CRYPT_PKEY_RSA;
    pubKey.id = CRYPT_PKEY_RSA;

    prvKey.key.rsaPrv.p = prvP;
    prvKey.key.rsaPrv.pLen = sizeof(prvP);
    prvKey.key.rsaPrv.q = prvQ;
    prvKey.key.rsaPrv.qLen = sizeof(prvQ);
    prvKey.key.rsaPrv.d = prvD;
    prvKey.key.rsaPrv.dLen = sizeof(prvD);
    prvKey.key.rsaPrv.n = prvN;
    prvKey.key.rsaPrv.nLen = sizeof(prvN);
    prvKey.key.rsaPrv.dQ = prvDq;
    prvKey.key.rsaPrv.dQLen = sizeof(prvDq);
    prvKey.key.rsaPrv.dP = prvDp;
    prvKey.key.rsaPrv.dPLen = sizeof(prvDp);
    prvKey.key.rsaPrv.e = e;
    prvKey.key.rsaPrv.eLen = sizeof(e);
    prvKey.key.rsaPrv.qInv = prvQInv;
    prvKey.key.rsaPrv.qInvLen = sizeof(prvQInv);

    pubKey.key.rsaPub.e = e;
    pubKey.key.rsaPub.eLen = sizeof(e);
    pubKey.key.rsaPub.n = prvN;
    pubKey.key.rsaPub.nLen = sizeof(prvN);
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    CRYPT_EAL_PkeyCtx *pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        "provider=default", isProvider);
    CRYPT_EAL_PkeyCtx *pubCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        "provider=default", isProvider);
    CRYPT_EAL_PkeyCtx *prvCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_TRUE(pubCtx != NULL);
    ASSERT_TRUE(prvCtx != NULL);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey, &pubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey, &prvKey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pubCtx, &pubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(prvCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_SUCCESS);

    prvKey.key.rsaPrv.dQ = wrong;
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE);

    prvKey.key.rsaPrv.dQ = prvDq;
    prvKey.key.rsaPrv.dP = wrong;
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE);

    prvKey.key.rsaPrv.dP = prvDp;
    prvKey.key.rsaPrv.qInv = wrong;
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE);

    prvKey.key.rsaPrv.qInv = prvQInv;
    prvKey.key.rsaPrv.d = wrong;
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE);

    prvKey.key.rsaPrv.d = prvD;
    prvKey.key.rsaPrv.p = wrong;
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE);

    prvKey.key.rsaPrv.p = prvP;
    prvKey.key.rsaPrv.q = wrong;
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE);

    prvKey.key.rsaPrv.q = prvQ;
    prvKey.key.rsaPrv.e = wrong;
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
    CRYPT_EAL_PkeyFreeCtx(pubCtx);
    CRYPT_EAL_PkeyFreeCtx(prvCtx);
    TestRandDeInit();
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_CHECK_PRV_TC001
 * @brief
 *   Create a RSA key pairs to check the prv key.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_CHECK_PRV_TC001(int bits, int isProvider)
{
#if !defined(HITLS_CRYPTO_RSA_CHECK)
    (void)bits;
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    BN_BigNum *n = NULL;
    BN_BigNum *d = NULL;
    CRYPT_RSA_Ctx *ctx = NULL;
    BN_BigNum *zero = BN_Create(0);

    SetRsaPara(&para, e, 3, bits);
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    CRYPT_EAL_PkeyCtx *pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPara(pkey, &para) == CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(NULL), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_RSA_ERR_NO_PRVKEY_INFO);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_SUCCESS);

    ctx = (CRYPT_RSA_Ctx *)pkey->key;
    n = ctx->prvKey->n;
    d = ctx->prvKey->d;

    ctx->prvKey->n = NULL;
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_RSA_ERR_NO_PRVKEY_INFO);

    ctx->prvKey->n = zero;
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_RSA_ERR_INVALID_PRVKEY);

    ctx->prvKey->n = n;
    ctx->prvKey->d = ctx->prvKey->n;
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_RSA_ERR_INVALID_PRVKEY);
    ctx->prvKey->d = d;
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
    BN_Destroy(zero);
    TestRandDeInit();
#endif
}

/* END_CASE */
#if defined(HITLS_CRYPTO_KEY_DECODE_CHAIN)
static int32_t ImportRsaKey(const BSL_Param *param, void *args)
{
    uint32_t bits = 0;
    uint32_t bitsLen = sizeof(bits);
    CRYPT_RSA_Ctx *importRsaCtx = CRYPT_RSA_NewCtx();
    if (importRsaCtx == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = CRYPT_RSA_Import(importRsaCtx, param);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_RSA_FreeCtx(importRsaCtx);
        return ret;
    }
    const BSL_Param *keyBitsParam = BSL_PARAM_FindConstParam(param, CRYPT_PARAM_RSA_BITS);
    if (keyBitsParam == NULL) {
        return CRYPT_INVALID_ARG;
    }
    ret = BSL_PARAM_GetValue(keyBitsParam, CRYPT_PARAM_RSA_BITS, BSL_PARAM_TYPE_UINT32, &bits, &bitsLen);
    if (ret != BSL_SUCCESS || bits < RSA_MIN_MODULUS_BITS || bits > RSA_MAX_MODULUS_BITS) {
        return CRYPT_INVALID_ARG;
    }

    *((CRYPT_RSA_Ctx **)args) = importRsaCtx;
    return CRYPT_SUCCESS;
}
#endif

/**
 * @test   SDV_CRYPTO_RSA_Import_Export_FUNC_TC001
 * @title  CRYPT_RSA_Import and CRYPT_RSA_Export test.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_Import_Export_FUNC_TC001(int bits)
{
#ifndef HITLS_CRYPTO_KEY_DECODE_CHAIN
    (void)bits;
    SKIP_TEST();
#else
    CRYPT_RSA_Ctx *srcRsaCtx = NULL;
    CRYPT_RSA_Ctx *dstRsaCtx = NULL;
    int32_t padType = CRYPT_EMSA_PKCSV15;
    int32_t pkcsv15 = CRYPT_MD_SHA256;
    uint8_t data[2] = {1};
    uint8_t signData[1024] = {};
    uint32_t signDataLen = sizeof(signData);
    uint8_t e[] = {0x01, 0x00, 0x01};
    BSL_Param param[3] = {
        {CRYPT_PARAM_PKEY_PROCESS_FUNC, BSL_PARAM_TYPE_FUNC_PTR, ImportRsaKey, 0, 0},
        {CRYPT_PARAM_PKEY_PROCESS_ARGS, BSL_PARAM_TYPE_CTX_PTR, &dstRsaCtx, 0, 0},
        BSL_PARAM_END
    };

    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    srcRsaCtx = CRYPT_RSA_NewCtx();
    ASSERT_TRUE(srcRsaCtx != NULL);

    CRYPT_RsaPara rsaPara = { e, sizeof(e), bits };
    ASSERT_EQ(CRYPT_RSA_SetPara(srcRsaCtx, &rsaPara), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_RSA_Gen(srcRsaCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_RSA_Ctrl(srcRsaCtx, CRYPT_CTRL_SET_RSA_PADDING, &padType, sizeof(padType)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_RSA_Ctrl(srcRsaCtx, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_RSA_Export(srcRsaCtx, param), CRYPT_SUCCESS);
    ASSERT_TRUE(dstRsaCtx != NULL);
    ASSERT_EQ(CRYPT_RSA_Sign(srcRsaCtx, CRYPT_MD_SHA256, data, sizeof(data), signData, &signDataLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_RSA_Verify(dstRsaCtx, CRYPT_MD_SHA256, data, sizeof(data), signData, signDataLen), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_RSA_FreeCtx(srcRsaCtx);
    CRYPT_RSA_FreeCtx(dstRsaCtx);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_Import_Export_FUNC_TC002
 * @title  CRYPT_RSA_Import and CRYPT_RSA_Export test.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_Import_Export_FUNC_TC002(int bits)
{
#ifndef HITLS_CRYPTO_KEY_DECODE_CHAIN
    (void)bits;
    SKIP_TEST();
#else
    CRYPT_RSA_Ctx *srcRsaCtx = NULL;
    CRYPT_RSA_Ctx *dstRsaCtx = NULL;
    CRYPT_RsaPadType padType = CRYPT_EMSA_PSS;
    RSA_PadingPara pssPara = {
        .saltLen = 30,
        .mdId = CRYPT_MD_SHA256,
        .mgfId = CRYPT_MD_SHA256
    };
    uint8_t data[2] = {1};
    uint8_t signData[1024] = {};
    uint32_t signDataLen = sizeof(signData);
    uint8_t e[] = {0x01, 0x00, 0x01};
    BSL_Param param[3] = {
        {CRYPT_PARAM_PKEY_PROCESS_FUNC, BSL_PARAM_TYPE_FUNC_PTR, ImportRsaKey, 0, 0},
        {CRYPT_PARAM_PKEY_PROCESS_ARGS, BSL_PARAM_TYPE_CTX_PTR, &dstRsaCtx, 0, 0},
        BSL_PARAM_END
    };

    BSL_Param pssParam[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &pssPara.mdId, sizeof(pssPara.mdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &pssPara.mgfId, sizeof(pssPara.mgfId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &pssPara.saltLen, sizeof(pssPara.saltLen), 0},
        BSL_PARAM_END};
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    srcRsaCtx = CRYPT_RSA_NewCtx();
    ASSERT_TRUE(srcRsaCtx != NULL);

    CRYPT_RsaPara rsaPara = { e, sizeof(e), bits };
    ASSERT_EQ(CRYPT_RSA_SetPara(srcRsaCtx, &rsaPara), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_RSA_Gen(srcRsaCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_RSA_Ctrl(srcRsaCtx, CRYPT_CTRL_SET_RSA_PADDING, &padType, sizeof(padType)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_RSA_Ctrl(srcRsaCtx, CRYPT_CTRL_SET_RSA_EMSA_PSS, &pssParam, sizeof(pssParam)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_RSA_Export(srcRsaCtx, param), CRYPT_SUCCESS);
    ASSERT_TRUE(dstRsaCtx != NULL);
    ASSERT_EQ(CRYPT_RSA_Sign(srcRsaCtx, CRYPT_MD_SHA256, data, sizeof(data), signData, &signDataLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_RSA_Verify(dstRsaCtx, CRYPT_MD_SHA256, data, sizeof(data), signData, signDataLen), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_RSA_FreeCtx(srcRsaCtx);
    CRYPT_RSA_FreeCtx(dstRsaCtx);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA512_GEN_SIGN_VERIFY_TC001
 * @title  RSA 512-bit: Key generation + PKCS#1 v1.5 + SHA1 sign/verify round-trip.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA512_GEN_SIGN_VERIFY_TC001(int isProvider)
{
#if !defined(HITLS_CRYPTO_RSA_SIGN) || !defined(HITLS_CRYPTO_RSA_EMSA_PKCSV15) || !defined(HITLS_CRYPTO_DRBG)
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    uint32_t signLen = 64;
    uint8_t data[10] = {0};
    uint32_t dataLen = sizeof(data);
    int32_t pkcsv15 = CRYPT_MD_SHA1;

    SetRsaPara(&para, e, 3, 512);
    uint8_t *sign = (uint8_t *)malloc(signLen);
    ASSERT_TRUE(sign != NULL);
    TestMemInit();

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetKeyBits(pkey), 512);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15)), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeySign(pkey, CRYPT_MD_SHA1, data, dataLen, sign, &signLen), CRYPT_SUCCESS);
    ASSERT_EQ(signLen, 64);
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(pkey, CRYPT_MD_SHA1, data, dataLen, sign, signLen), CRYPT_SUCCESS);

    pkcsv15 = CRYPT_MD_SHA256;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySign(pkey, CRYPT_MD_SHA256, data, dataLen, sign, &signLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(pkey, CRYPT_MD_SHA256, data, dataLen, sign, signLen), CRYPT_SUCCESS);

    pkcsv15 = CRYPT_MD_SHA384;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySign(pkey, CRYPT_MD_SHA384, data, dataLen, sign, &signLen), CRYPT_RSA_BUFF_LEN_NOT_ENOUGH);
EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
    free(sign);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA512_OAEP_SHA1_TC001
 * @title  RSA 512-bit: OAEP + SHA1 encrypt/decrypt should succeed.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA512_OAEP_SHA1_TC001(int isProvider)
{
#if !defined(HITLS_CRYPTO_RSAES_OAEP) || !defined(HITLS_CRYPTO_RSA_ENCRYPT) || \
    !defined(HITLS_CRYPTO_RSA_DECRYPT) || !defined(HITLS_CRYPTO_DRBG)
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    // For OAEP, the maximum data length is 22 bytes.
    uint8_t plaintext[22] = {0};
    uint8_t ct[64] = {0};
    uint8_t pt[64] = {0};
    uint32_t ctLen = sizeof(ct);
    uint32_t ptLen = sizeof(pt);
    CRYPT_MD_AlgId hashId = CRYPT_MD_SHA1;
    BSL_Param oaepParam[3] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &hashId, sizeof(hashId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &hashId, sizeof(hashId), 0},
        BSL_PARAM_END};

    SetRsaPara(&para, e, 3, 512);
    TestMemInit();

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_CIPHER_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);

    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_RSAES_OAEP, oaepParam, 0), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyEncrypt(pkey, plaintext, sizeof(plaintext), ct, &ctLen), CRYPT_SUCCESS);
    ASSERT_EQ(ctLen, 64u);

    ASSERT_EQ(CRYPT_EAL_PkeyDecrypt(pkey, ct, ctLen, pt, &ptLen), CRYPT_SUCCESS);
    ASSERT_EQ(ptLen, sizeof(plaintext));
    ASSERT_EQ(memcmp(pt, plaintext, ptLen), 0);

    uint8_t plaintext1[23] = {0};
    ASSERT_EQ(CRYPT_EAL_PkeyEncrypt(pkey, plaintext1, sizeof(plaintext1), ct, &ctLen), CRYPT_RSA_ERR_ENC_BITS);

EXIT:
    CRYPT_EAL_RandDeinit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA512_OAEP_SHA256_FAIL_TC001
 * @title  RSA 512-bit: OAEP + SHA256 encrypt must fail (modulus too short).
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA512_OAEP_SHA256_FAIL_TC001(int isProvider)
{
#if !defined(HITLS_CRYPTO_RSAES_OAEP) || !defined(HITLS_CRYPTO_RSA_ENCRYPT) || !defined(HITLS_CRYPTO_DRBG)
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    uint8_t ct[64] = {0};
    uint32_t ctLen = sizeof(ct);
    CRYPT_MD_AlgId hashId = CRYPT_MD_SHA256;
    BSL_Param oaepParam[3] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &hashId, sizeof(hashId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &hashId, sizeof(hashId), 0},
        BSL_PARAM_END};

    SetRsaPara(&para, e, 3, 512);
    TestMemInit();

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_CIPHER_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);

    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_RSAES_OAEP, oaepParam, 0), CRYPT_SUCCESS);

    /* 0-byte plaintext: overhead = 2*32+2 = 66 > 64 => must fail */
    ASSERT_EQ(CRYPT_EAL_PkeyEncrypt(pkey, NULL, 0, ct, &ctLen), CRYPT_RSA_ERR_ENC_BITS);

EXIT:
    CRYPT_EAL_RandDeinit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA512_PKCS1_ENCRYPT_TC001
 * @title  RSA 512-bit: PKCS1 encrypt/decrypt.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA512_PKCS1_ENCRYPT_TC001(int isProvider)
{
#if !defined(HITLS_CRYPTO_RSAES_PKCSV15) || !defined(HITLS_CRYPTO_RSA_ENCRYPT) || !defined(HITLS_CRYPTO_DRBG)
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    uint8_t ct[64] = {0};
    uint32_t ctLen = sizeof(ct);
    int32_t pkcsv15 = 0;
    // (0x00 || 0x02 || ps || 0x00 || data) -> ptLen <= 53
    uint8_t pt[53] = {1};
    uint32_t ptLen = sizeof(pt);
    uint8_t pt1[53] = {0};
    uint32_t ptLen1 = sizeof(pt1);

    SetRsaPara(&para, e, 3, 512);
    TestMemInit();

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_CIPHER_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);

    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_RSAES_PKCSV15, &pkcsv15, sizeof(pkcsv15)) == CRYPT_SUCCESS);

    ASSERT_TRUE(CRYPT_EAL_PkeyEncrypt(pkey, pt, ptLen, ct, &ctLen) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyDecrypt(pkey, ct, ctLen, pt1, &ptLen1) == CRYPT_SUCCESS);
    ASSERT_EQ(ptLen1, ptLen);
    ASSERT_TRUE(memcmp(pt, pt1, ptLen) == 0);

    uint8_t pt2[54] = {0};
    ASSERT_TRUE(CRYPT_EAL_PkeyEncrypt(pkey, pt2, sizeof(pt2), ct, &ctLen) == CRYPT_RSA_ERR_ENC_BITS);

EXIT:
    CRYPT_EAL_RandDeinit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA512_PSS_SALT0_TC001
 * @title  RSA 512-bit: PSS + SHA1 + saltLen=0 sign/verify should succeed.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA512_PSS_SALT0_TC001(int isProvider, int md, int hashLen, int sLen, int rest)
{
#if !defined(HITLS_CRYPTO_RSA_SIGN) || !defined(HITLS_CRYPTO_RSA_EMSA_PSS) || !defined(HITLS_CRYPTO_DRBG)
    (void)isProvider;
    (void)md;
    (void)hashLen;
    (void)sLen;
    (void)rest;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    uint8_t *sign = NULL;
    uint32_t signLen = 64;
    uint8_t dataHash[64] = {0};
    CRYPT_MD_AlgId mdId = (CRYPT_MD_AlgId)md;
    int32_t saltLen = (int32_t)sLen;
    BSL_Param pssParam[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &saltLen, sizeof(saltLen), 0},
        BSL_PARAM_END};

    SetRsaPara(&para, e, 3, 512);
    sign = (uint8_t *)malloc(signLen);
    ASSERT_TRUE(sign != NULL);
    TestMemInit();

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeySignData(pkey, dataHash, (uint32_t)hashLen, sign, &signLen), rest);
    if (rest == CRYPT_SUCCESS) {
        ASSERT_EQ(CRYPT_EAL_PkeyVerifyData(pkey, dataHash, (uint32_t)hashLen, sign, signLen), rest);
    }

    if (saltLen >= 0) {
        saltLen += 1;
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PSS, &pssParam, 0), CRYPT_RSA_ERR_PSS_SALT_LEN);
    }

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
    free(sign);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA512_KEY_IMPORT_EXPORT_TC001
 * @title  RSA 512-bit: keygen on ctx, export pub key to pubCtx and prv key to prvCtx, prvCtx signs and pubCtx verifies.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA512_KEY_IMPORT_EXPORT_TC001(int isProvider)
{
#if !defined(HITLS_CRYPTO_RSA_SIGN) || !defined(HITLS_CRYPTO_RSA_EMSA_PSS) || !defined(HITLS_CRYPTO_DRBG)
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};

    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyCtx *pubCtx = NULL;
    CRYPT_EAL_PkeyCtx *prvCtx = NULL;

    uint8_t pubN[64] = {0};
    uint8_t pubE[64] = {0};
    CRYPT_EAL_PkeyPub pubKey = {0};

    uint8_t prvN[64] = {0};
    uint8_t prvD[64] = {0};
    uint8_t prvP[32] = {0};
    uint8_t prvQ[32] = {0};
    CRYPT_EAL_PkeyPrv prvKey = {0};

    uint8_t *sign = NULL;
    uint32_t signLen = 64;
    uint8_t dataHash[20] = {0};
    uint32_t hashLen = sizeof(dataHash);
    CRYPT_MD_AlgId mdId = CRYPT_MD_SHA1;
    int32_t saltLen = 0;
    BSL_Param pssParam[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &saltLen, sizeof(saltLen), 0},
        BSL_PARAM_END};

    SetRsaPara(&para, e, sizeof(e), 512);
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    sign = (uint8_t *)malloc(signLen);
    ASSERT_TRUE(sign != NULL);

    ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(ctx, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(ctx), CRYPT_SUCCESS);

    SetRsaPubKey(&pubKey, pubN, 64, pubE, 64);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(ctx, &pubKey), CRYPT_SUCCESS);

    pubCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pubCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pubCtx, &pubKey), CRYPT_SUCCESS);

    SetRsaPrvKey(&prvKey, prvN, 64, prvD, 64);
    prvKey.key.rsaPrv.p = prvP;
    prvKey.key.rsaPrv.pLen = 32;
    prvKey.key.rsaPrv.q = prvQ;
    prvKey.key.rsaPrv.qLen = 32;
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(ctx, &prvKey), CRYPT_SUCCESS);

    prvCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(prvCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &prvKey), CRYPT_SUCCESS); // it will to cal crt params.

    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(prvCtx, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySignData(prvCtx, dataHash, hashLen, sign, &signLen), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pubCtx, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerifyData(pubCtx, dataHash, hashLen, sign, signLen), CRYPT_SUCCESS);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_EAL_PkeyFreeCtx(pubCtx);
    CRYPT_EAL_PkeyFreeCtx(prvCtx);
    free(sign);
#endif
}
/* END_CASE */

#ifdef HITLS_CRYPTO_BN_CB
STUB_DEFINE_RET2(void *, BSL_SAL_Calloc, uint32_t, uint32_t);

static void *RsaBnCbCallocFail(uint32_t count, uint32_t size)
{
    (void)count;
    (void)size;
    return NULL;
}

static uint32_t g_rsaBnCbCallCount = 0;
static bool g_rsaBnCbParamValid = true;
static int32_t g_rsaBnCbRet = CRYPT_SUCCESS;
static uint32_t g_rsaBnCbCancelAt = 0;
static uint32_t g_rsaBnCbLastIteration = 0;

static bool g_rsaBnCbUserDataIsNull = true;

static int32_t RsaBnGenCb(void *userData, BSL_Param *param)
{
    uint32_t iteration = 0;
    uint32_t len = sizeof(iteration);
    if (userData != NULL) {
        g_rsaBnCbUserDataIsNull = false;
    }
    if (param == NULL || BSL_PARAM_GetValue(param, CRYPT_PARAM_BN_CB_ITER, BSL_PARAM_TYPE_UINT32,
        &iteration, &len) != BSL_SUCCESS) {
        g_rsaBnCbParamValid = false;
        return CRYPT_INVALID_ARG;
    }
    g_rsaBnCbCallCount++;
    g_rsaBnCbLastIteration = iteration;
    if (g_rsaBnCbCancelAt != 0 && g_rsaBnCbCallCount >= g_rsaBnCbCancelAt) {
        return g_rsaBnCbRet;
    }
    return CRYPT_SUCCESS;
}
#endif

/**
 * @test   SDV_CRYPTO_RSA_BN_GEN_CB_FUNC_TC001
 * @title  RSA key generation invokes the configured callback with NULL user data.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_BN_GEN_CB_FUNC_TC001(int bits, int isProvider)
{
#if !defined(HITLS_CRYPTO_BN_CB) || !defined(HITLS_CRYPTO_RSA_GEN)
    (void)bits;
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PKEY_CB callback = RsaBnGenCb;
    CRYPT_EAL_PkeyCtx *pkey = NULL;

    SetRsaPara(&para, e, sizeof(e), bits);
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_BN_GEN_CB, &callback, 0), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_BN_GEN_CB, &callback, sizeof(callback)), CRYPT_SUCCESS);

    g_rsaBnCbCallCount = 0;
    g_rsaBnCbParamValid = true;
    g_rsaBnCbRet = CRYPT_SUCCESS;
    g_rsaBnCbCancelAt = 0;
    g_rsaBnCbLastIteration = 0;
    g_rsaBnCbUserDataIsNull = true;
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_TRUE(g_rsaBnCbCallCount > 0);
    ASSERT_TRUE(g_rsaBnCbParamValid);
    ASSERT_TRUE(g_rsaBnCbUserDataIsNull);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_BN_GEN_CB_CTRL_TC001
 * @title  BN generation callback control parameter validation.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_BN_GEN_CB_CTRL_TC001(int isProvider)
{
#if !defined(HITLS_CRYPTO_BN_CB) || !defined(HITLS_CRYPTO_RSA_GEN)
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PKEY_CB callback = RsaBnGenCb;
    CRYPT_EAL_PkeyCtx *pkey = NULL;

    SetRsaPara(&para, e, sizeof(e), 512);
    TestMemInit();
    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_BN_GEN_CB, &callback, 0), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_BN_GEN_CB, &callback, sizeof(callback) - 1), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_BN_GEN_CB, &callback, sizeof(callback) + 1), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_BN_GEN_CB, &callback, (uint32_t)-1), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_BN_GEN_CB, NULL, sizeof(callback)), CRYPT_NULL_INPUT);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_BN_GEN_CB_ERROR_TC001
 * @title  BN generation callback error propagation by RSA key size.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_BN_GEN_CB_ERROR_TC001(int bits, int isProvider, int cbRet)
{
#if !defined(HITLS_CRYPTO_BN_CB) || !defined(HITLS_CRYPTO_RSA_GEN)
    (void)bits;
    (void)isProvider;
    (void)cbRet;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PKEY_CB callback = RsaBnGenCb;
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    int32_t ret;

    SetRsaPara(&para, e, sizeof(e), bits);
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_BN_GEN_CB, &callback, sizeof(callback)), CRYPT_SUCCESS);
    g_rsaBnCbCallCount = 0;
    g_rsaBnCbParamValid = true;
    g_rsaBnCbRet = cbRet;
    g_rsaBnCbCancelAt = 1;
    ret = CRYPT_EAL_PkeyGen(pkey);
    if (bits < 1024) {
        ASSERT_EQ(ret, CRYPT_BN_NOR_GEN_PRIME);
        ASSERT_TRUE(g_rsaBnCbCallCount > 1);
    } else {
        ASSERT_EQ(ret, cbRet);
        ASSERT_EQ(g_rsaBnCbCallCount, 1);
    }
    ASSERT_TRUE(g_rsaBnCbParamValid);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_BN_GEN_CB_CLEAR_TC001
 * @title  Clearing the callback removes the callback from subsequent generation.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_BN_GEN_CB_CLEAR_TC001(int isProvider)
{
#if !defined(HITLS_CRYPTO_BN_CB) || !defined(HITLS_CRYPTO_RSA_GEN)
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PKEY_CB callback = RsaBnGenCb;
    CRYPT_EAL_PKEY_CB clearCallback = NULL;
    CRYPT_EAL_PkeyCtx *pkey = NULL;

    SetRsaPara(&para, e, sizeof(e), 512);
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_BN_GEN_CB, &callback, sizeof(callback)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_BN_GEN_CB, &clearCallback, sizeof(clearCallback)), CRYPT_SUCCESS);
    g_rsaBnCbCallCount = 0;
    g_rsaBnCbParamValid = true;
    g_rsaBnCbRet = CRYPT_SUCCESS;
    g_rsaBnCbCancelAt = 0;
    g_rsaBnCbLastIteration = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_EQ(g_rsaBnCbCallCount, 0);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_BN_GEN_CB_DUP_TC001
 * @title  Duplicated RSA context retains the callback configuration.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_BN_GEN_CB_DUP_TC001(int isProvider)
{
#if !defined(HITLS_CRYPTO_BN_CB) || !defined(HITLS_CRYPTO_RSA_GEN)
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PKEY_CB callback = RsaBnGenCb;
    CRYPT_EAL_PkeyCtx *source = NULL;
    CRYPT_EAL_PkeyCtx *duplicate = NULL;

    SetRsaPara(&para, e, sizeof(e), 512);
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    source = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(source != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(source, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(source, CRYPT_CTRL_SET_BN_GEN_CB, &callback, sizeof(callback)), CRYPT_SUCCESS);
    duplicate = CRYPT_EAL_PkeyDupCtx(source);
    ASSERT_TRUE(duplicate != NULL);
    g_rsaBnCbCallCount = 0;
    g_rsaBnCbParamValid = true;
    g_rsaBnCbRet = CRYPT_SUCCESS;
    g_rsaBnCbCancelAt = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyGen(source), CRYPT_SUCCESS);
    ASSERT_TRUE(g_rsaBnCbCallCount > 0);
    g_rsaBnCbCallCount = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyGen(duplicate), CRYPT_SUCCESS);
    ASSERT_TRUE(g_rsaBnCbCallCount > 0);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(source);
    CRYPT_EAL_PkeyFreeCtx(duplicate);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_BN_GEN_CB_CANCEL_TC001
 * @title  Callback cancellation at a configured invocation count.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_BN_GEN_CB_CANCEL_TC001(int isProvider)
{
#if !defined(HITLS_CRYPTO_BN_CB) || !defined(HITLS_CRYPTO_RSA_GEN)
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PKEY_CB callback = RsaBnGenCb;
    CRYPT_EAL_PkeyCtx *pkey = NULL;

    SetRsaPara(&para, e, sizeof(e), 1024);
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_BN_GEN_CB, &callback, sizeof(callback)), CRYPT_SUCCESS);
    g_rsaBnCbCallCount = 0;
    g_rsaBnCbParamValid = true;
    g_rsaBnCbRet = CRYPT_CALLBACK_ERROR;
    g_rsaBnCbCancelAt = 2;
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_CALLBACK_ERROR);
    ASSERT_EQ(g_rsaBnCbCallCount, 2);
    ASSERT_TRUE(g_rsaBnCbParamValid);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_RSA_BN_GEN_CB_OOM_TC001
 * @title  Callback context allocation failure is returned to the caller.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_RSA_BN_GEN_CB_OOM_TC001(int isProvider)
{
#if !defined(HITLS_CRYPTO_BN_CB) || !defined(HITLS_CRYPTO_RSA_GEN)
    (void)isProvider;
    SKIP_TEST();
#else
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PKEY_CB callback = RsaBnGenCb;
    CRYPT_EAL_PkeyCtx *pkey = NULL;

    SetRsaPara(&para, e, sizeof(e), 512);
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_BN_GEN_CB, &callback, sizeof(callback)), CRYPT_SUCCESS);
    STUB_REPLACE(BSL_SAL_Calloc, RsaBnCbCallocFail);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_MEM_ALLOC_FAIL);

EXIT:
    STUB_RESTORE(BSL_SAL_Calloc);
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
#endif
}
/* END_CASE */

