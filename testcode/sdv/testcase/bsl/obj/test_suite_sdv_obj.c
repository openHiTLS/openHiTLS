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

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include "bsl_sal.h"
#include "bsl_errno.h"
#include "bsl_obj.h"
#include "bsl_obj_internal.h"
#include "bsl_hash.h"
#include "stub_utils.h"
/* END_HEADER */

extern BslOidInfo g_oidTable[];
extern uint32_t g_tableSize;

#ifdef HITLS_BSL_OBJ_CUSTOM
static int32_t PthreadRunOnce(uint32_t *onceControl, BSL_SAL_ThreadInitRoutine initFunc)
{
    if (onceControl == NULL || initFunc == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }

    pthread_once_t *tmpOnce = (pthread_once_t *)onceControl;
    if (pthread_once(tmpOnce, initFunc) != 0) {
        return BSL_SAL_ERR_UNKNOWN;
    }
    return BSL_SUCCESS;
}
#endif // HITLS_BSL_OBJ_CUSTOM

/**
 * @test SDV_BSL_OBJ_CID_OID_FUNC_TC001
 * @title check whether the relative sequence of cid and oid tables is corrent
 * @expect success
 */
/* BEGIN_CASE */
void SDV_BSL_OBJ_CID_OID_FUNC_TC001()
{
    int32_t cidIndex = 0;
    int32_t oidIndex = 0;
    int32_t ret = 0;
    while (cidIndex < BSL_CID_MAX && oidIndex < (int32_t)g_tableSize) {
        if ((int32_t)g_oidTable[oidIndex].cid == cidIndex) {
            ret++;
            cidIndex++;
            oidIndex++;
            continue;
        }
        if ((int32_t)g_oidTable[oidIndex].cid > cidIndex) {
            cidIndex++;
            continue;
        }
        oidIndex++;
    }
    ASSERT_TRUE(ret == (int32_t)g_tableSize);
EXIT:
    return;
}

/* END_CASE */

/**
 * @test SDV_BSL_OBJ_CREATE_SIGN_ID_TC001
 * @title Test BSL_OBJ_CreateSignId functionality
 * @expect success
 */
/* BEGIN_CASE */
void SDV_BSL_OBJ_CREATE_SIGN_ID_TC001(void)
{
#ifndef HITLS_BSL_OBJ_CUSTOM
    SKIP_TEST();
#else
    BslCid signId = BSL_CID_MAX - 1;
    BslCid asymId = BSL_CID_RSA;
    BslCid hashId = BSL_CID_MAX - 2;

    TestMemInit();
    (void)BSL_SAL_CallBack_Ctrl(BSL_SAL_THREAD_RUN_ONCE_CB_FUNC, PthreadRunOnce);
    ASSERT_EQ(BSL_OBJ_CreateSignId(signId, asymId, hashId), BSL_SUCCESS);

    BslCid retrievedAsymId = BSL_OBJ_GetAsymAlgIdFromSignId(signId);
    ASSERT_EQ(asymId, retrievedAsymId);

    int32_t retrievedHashId = 0;
    ASSERT_EQ(OBJ_GetHashIdFromSignId(signId, &retrievedHashId), BSL_SUCCESS);
    ASSERT_EQ(hashId, retrievedHashId);

    BslCid retrievedSignId = BSL_OBJ_GetSignIdFromHashAndAsymId(asymId, hashId);
    ASSERT_EQ(signId, retrievedSignId);

    ASSERT_EQ(BSL_OBJ_CreateSignId(signId, asymId, hashId), BSL_SUCCESS);
    signId = BSL_CID_SHA256WITHRSAENCRYPTION;
    ASSERT_EQ(BSL_OBJ_CreateSignId(signId, asymId, hashId), BSL_SUCCESS);

    ASSERT_EQ(BSL_OBJ_CreateSignId(BSL_CID_UNKNOWN, asymId, hashId), BSL_INVALID_ARG);

    ASSERT_EQ(BSL_OBJ_CreateSignId(signId, BSL_CID_UNKNOWN, hashId), BSL_INVALID_ARG);

    ASSERT_EQ(BSL_OBJ_CreateSignId(signId, asymId, BSL_CID_UNKNOWN), BSL_SUCCESS);

    BSL_OBJ_FreeSignHashTable();
EXIT:
    return;
#endif
}
/* END_CASE */

#ifdef HITLS_BSL_OBJ_CUSTOM
extern BSL_HASH_Hash *g_signHashTable;
#endif

/* BEGIN_CASE */
void SDV_BSL_OBJ_CREATE_SIGN_ID_TC002(void)
{
#ifndef HITLS_BSL_OBJ_CUSTOM
    SKIP_TEST();
#else
    BslCid signId = BSL_CID_MAX - 1;
    BslCid asymId = BSL_CID_RSA;
    BslCid hashId = BSL_CID_MAX - 2;
    TestMemInit();
    BSL_OBJ_FreeSignHashTable();
    ASSERT_TRUE(g_signHashTable == NULL);
    (void)BSL_SAL_CallBack_Ctrl(BSL_SAL_THREAD_RUN_ONCE_CB_FUNC, PthreadRunOnce);
    TestErrClear();
    ASSERT_EQ(BSL_OBJ_CreateSignId(signId, asymId, hashId), BSL_SUCCESS);
    ASSERT_TRUE(g_signHashTable != NULL);
    ASSERT_EQ(BSL_HASH_Size(g_signHashTable), 1);

    BSL_OBJ_FreeSignHashTable();
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
#endif
}
/* END_CASE */

/**
 * @test SDV_BSL_OBJ_CREATE_TC001
 * @title Test BSL_OBJ_Create functionality
 * @expect success
 */
/* BEGIN_CASE */
void SDV_BSL_OBJ_CREATE_TC001()
{
#ifndef HITLS_BSL_OBJ_CUSTOM
    SKIP_TEST();
#else
    char *testOidName = "TEST-OID";
    BslCid testCid = BSL_CID_MAX + 1;
    char testOidData[] = "\52\206\110\206\367\15\1\11\30";
    BslOidString testOid = {9, testOidData, BSL_OID_GLOBAL};

    const char *aesOidName = "AES128-CBC";
    BslCid aesCid = BSL_CID_AES128_CBC;
    char aesOidData[] = "\140\206\110\1\145\3\4\1\2";

    TestMemInit();
    (void)BSL_SAL_CallBack_Ctrl(BSL_SAL_THREAD_RUN_ONCE_CB_FUNC, PthreadRunOnce);
    ASSERT_EQ(BSL_OBJ_Create(aesOidData, 9, aesOidName, aesCid), BSL_SUCCESS);

    ASSERT_EQ(BSL_OBJ_Create(testOidData, 9, testOidName, testCid), BSL_SUCCESS);

    BslCid retrievedCid = BSL_OBJ_GetCID(&testOid);
    ASSERT_EQ(testCid, retrievedCid);

    BslOidString *retrievedOid = BSL_OBJ_GetOID(testCid);
    ASSERT_TRUE(retrievedOid != NULL);
    ASSERT_EQ(testOid.octetLen, retrievedOid->octetLen);
    ASSERT_EQ(memcmp(testOid.octs, retrievedOid->octs, testOid.octetLen), 0);

    const char *retrievedName = BSL_OBJ_GetOidNameFromOid(&testOid);
    ASSERT_TRUE(retrievedName != NULL);
    ASSERT_EQ(strcmp(testOidName, retrievedName), 0);

    ASSERT_EQ(BSL_OBJ_Create(testOidData, 9, testOidName, testCid), BSL_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    ASSERT_EQ(BSL_OBJ_Create(NULL, 9, testOidName, testCid), BSL_INVALID_ARG);

    ASSERT_EQ(BSL_OBJ_Create(testOidData, 9, NULL, testCid), BSL_INVALID_ARG);

    ASSERT_EQ(BSL_OBJ_Create(testOidData, 9, testOidName, BSL_CID_UNKNOWN), BSL_INVALID_ARG);

    BSL_OBJ_FreeHashTable();
EXIT:
    return;
#endif
}
/* END_CASE */

/**
 * @test SDV_BSL_OBJ_HASH_TABLE_LOOKUP_TC001
 * @title Test hash table lookup functionality for OIDs and CIDs
 * @expect success
 */
/* BEGIN_CASE */
void SDV_BSL_OBJ_HASH_TABLE_LOOKUP_TC001()
{
#ifndef HITLS_BSL_OBJ_CUSTOM
    SKIP_TEST();
#else
    int32_t ret;
    BslOidString testOid1, testOid2;
    const char *testOidName1 = "TEST-OID-1";
    const char *testOidName2 = "TEST-OID-2";
    BslCid testCid1 = BSL_CID_MAX + 1;
    BslCid testCid2 = BSL_CID_MAX + 2;

    char testOidData1[] = "\52\206\110\206\367\15\1\11\31";
    char testOidData2[] = "\52\206\110\206\367\15\1\11\32";

    testOid1.octetLen = sizeof(testOidData1);
    testOid1.octs = testOidData1;
    testOid1.flags = BSL_OID_GLOBAL;

    testOid2.octetLen = sizeof(testOidData2);
    testOid2.octs = testOidData2;
    testOid2.flags = BSL_OID_GLOBAL;

    TestMemInit();
    (void)BSL_SAL_CallBack_Ctrl(BSL_SAL_THREAD_RUN_ONCE_CB_FUNC, PthreadRunOnce);
    ret = BSL_OBJ_Create(testOidData1, sizeof(testOidData1), testOidName1, testCid1);
    ASSERT_EQ(BSL_SUCCESS, ret);

    ret = BSL_OBJ_Create(testOidData2, sizeof(testOidData2), testOidName2, testCid2);
    ASSERT_EQ(BSL_SUCCESS, ret);

    BslCid retrievedCid1 = BSL_OBJ_GetCID(&testOid1);
    ASSERT_EQ(testCid1, retrievedCid1);

    BslCid retrievedCid2 = BSL_OBJ_GetCID(&testOid2);
    ASSERT_EQ(testCid2, retrievedCid2);

    BslOidString *retrievedOid1 = BSL_OBJ_GetOID(testCid1);
    ASSERT_TRUE(retrievedOid1 != NULL);
    ASSERT_EQ(testOid1.octetLen, retrievedOid1->octetLen);
    ASSERT_EQ(memcmp(testOid1.octs, retrievedOid1->octs, testOid1.octetLen), 0);

    BslOidString *retrievedOid2 = BSL_OBJ_GetOID(testCid2);
    ASSERT_TRUE(retrievedOid2 != NULL);
    ASSERT_EQ(testOid2.octetLen, retrievedOid2->octetLen);
    ASSERT_EQ(memcmp(testOid2.octs, retrievedOid2->octs, testOid2.octetLen), 0);

    const char *retrievedName1 = BSL_OBJ_GetOidNameFromOid(&testOid1);
    ASSERT_TRUE(retrievedName1 != NULL);
    ASSERT_EQ(strcmp(testOidName1, retrievedName1), 0);

    const char *retrievedName2 = BSL_OBJ_GetOidNameFromOid(&testOid2);
    ASSERT_TRUE(retrievedName2 != NULL);
    ASSERT_EQ(strcmp(testOidName2, retrievedName2), 0);

    BSL_OBJ_FreeHashTable();
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
#endif
}
/* END_CASE */

/**
 * @test SDV_BSL_OBJ_GetOIDNUMBERICSTRING_FUNC_TC001
 * @title Test converting an ASN.1 OID to its numeric representation
 * @expect success
 */
/* BEGIN_CASE */
void SDV_BSL_OBJ_GetOIDNUMBERICSTRING_FUNC_TC001(Hex *str, char *expect)
{
    char *oid = NULL;
    uint8_t *hexOid = NULL;
    TestMemInit();
    oid = BSL_OBJ_GetOidNumericString(str->x, str->len);
    ASSERT_TRUE(oid != NULL);
    ASSERT_EQ(memcmp(oid, expect, strlen(expect)), 0);

    uint32_t outLen = 0;
    hexOid = BSL_OBJ_GetOidFromNumericString(expect, strlen(expect), &outLen);
    ASSERT_TRUE(hexOid != NULL);
    ASSERT_EQ(outLen, str->len);
    ASSERT_COMPARE("test obj", hexOid, outLen, str->x, str->len);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    if (oid != NULL) {
        free(oid);
    }
    BSL_SAL_Free(hexOid);
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_OBJ_GetOIDNUMBERICSTRING_FUNC_TC002
 * @title Test converting an ASN.1 OID to its numeric representation (Counterexample)
 * @expect success
 */
/* BEGIN_CASE */
void SDV_BSL_OBJ_GetOIDNUMBERICSTRING_FUNC_TC002(Hex *str)
{
    ASSERT_TRUE(BSL_OBJ_GetOidNumericString(str->x, str->len) == NULL);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_OBJ_GetOIDNUMBERICSTRING_FUNC_TC001
 * @title Exception Parameter Testing for the BSL_OBJ_GetOidFromNumericString Function.
 * @expect success
 */
/* BEGIN_CASE */
void SDV_BSL_OBJ_GETOID_FROM_NUMBERIC_FUNC_TC001(char *expect)
{
    TestMemInit();
    uint32_t outLen = 0;
    uint8_t *hexOid = NULL;
    ASSERT_TRUE(BSL_OBJ_GetOidFromNumericString(NULL, 0, &outLen) == NULL);
    ASSERT_TRUE(BSL_OBJ_GetOidFromNumericString(expect, strlen(expect), NULL) == NULL);
    hexOid = BSL_OBJ_GetOidFromNumericString(expect, strlen(expect), &outLen);
    ASSERT_TRUE(hexOid == NULL);
EXIT:
    BSL_SAL_FREE(hexOid);
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_OID_LENGTH_CHECK_TC001
 * @title Verify that octetLen matches the actual length of octs in OID table
 * @expect success
 */
/* BEGIN_CASE */
void SDV_BSL_OID_LENGTH_CHECK_TC001()
{
    static const int32_t KNOWN_EXCEPTIONS = 6;

    int32_t oidIndex = 0;
    int32_t totalCount = 0;
    int32_t passedCount = 0;
    BslOidInfo oidInfo;
    uint32_t octetLen;
    uint32_t actualLen;

    while (oidIndex < (int32_t)g_tableSize) {
        oidInfo = g_oidTable[oidIndex];
        octetLen = oidInfo.strOid.octetLen;
        actualLen = strlen(oidInfo.strOid.octs);

        totalCount++;
        if (octetLen == actualLen) {
            passedCount++;
        }
        oidIndex++;
    }

    ASSERT_TRUE(totalCount == passedCount + KNOWN_EXCEPTIONS);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_OBJ_MTC_DRAFT09_OIDS_TC001
 * @title Verify draft-09 MTC and RFC 9925 unsigned OIDs register and round-trip cleanly
 * @precon HITLS_PKI_MTC is enabled.
 * @brief Look up all four OIDs by CID and DER encoding, then compare their registered names.
 * @expect Each entry round-trips to its assigned CID in the range 5500 through 5503.
 */
/* BEGIN_CASE */
void SDV_BSL_OBJ_MTC_DRAFT09_OIDS_TC001(void)
{
#ifndef HITLS_PKI_MTC
    SKIP_TEST();
#else
    static const struct {
        BslCid cid;
        const uint8_t oid[8];
        uint32_t oidLen;
        const char *name;
    } kCases[] = {
        { BSL_CID_MTC_PROOF, {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43}, 8, "id-alg-mtcProof" },
        { BSL_CID_PE_MTC_CA_SHA256, {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x26}, 8,
            "id-pe-mtcCertificationAuthority-SHA256" },
        { BSL_CID_RDNA_TRUST_ANCHOR_ID, {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03}, 8,
            "id-rdna-trustAnchorID" },
        { BSL_CID_ALG_UNSIGNED, {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24}, 8, "id-alg-unsigned" },
    };

    ASSERT_EQ(BSL_CID_MTC_PROOF, 5500);
    ASSERT_EQ(BSL_CID_PE_MTC_CA_SHA256, 5501);
    ASSERT_EQ(BSL_CID_RDNA_TRUST_ANCHOR_ID, 5502);
    ASSERT_EQ(BSL_CID_ALG_UNSIGNED, 5503);
    ASSERT_TRUE(BSL_CID_MAX > BSL_CID_ALG_UNSIGNED);

    for (uint32_t i = 0; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
        BslOidString *oid = BSL_OBJ_GetOID(kCases[i].cid);
        ASSERT_TRUE(oid != NULL);
        ASSERT_EQ(oid->octetLen, kCases[i].oidLen);
        ASSERT_EQ(memcmp(oid->octs, kCases[i].oid, kCases[i].oidLen), 0);
        ASSERT_EQ(BSL_OBJ_GetCID(oid), kCases[i].cid);
        ASSERT_EQ(BSL_OBJ_GetCidFromOidBuff(kCases[i].oid, kCases[i].oidLen), kCases[i].cid);
        ASSERT_EQ(strcmp(BSL_OBJ_GetOidNameFromOid(oid), kCases[i].name), 0);
    }
EXIT:
    return;
#endif
}
/* END_CASE */

/**
 * @test SDV_BSL_OBJ_MTC_OFF_ISOLATION_TC001
 * @title Verify MTC CID range and OID registration with MTC enabled and disabled
 * @precon nan
 * @brief  1. Check that the MTC CIDs are below BSL_CID_MAX in both builds.
 *         2. Query the four draft-09 MTC/RFC 9925 OIDs by DER buffer and numeric CID 5500..5503.
 * @expect When HITLS_PKI_MTC is disabled, all four lookups return BSL_CID_UNKNOWN / NULL; when enabled, all resolve.
 */
/* BEGIN_CASE */
void SDV_BSL_OBJ_MTC_OFF_ISOLATION_TC001(void)
{
    static const uint8_t kMtcOids[][8] = {
        {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43}, /* id-alg-mtcProof */
        {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x26}, /* id-pe-mtcCertificationAuthority-SHA256 */
        {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03}, /* id-rdna-trustAnchorID */
        {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24}, /* id-alg-unsigned */
    };
    ASSERT_TRUE(BSL_CID_MAX > BSL_CID_ALG_UNSIGNED);

    for (uint32_t i = 0; i < sizeof(kMtcOids) / sizeof(kMtcOids[0]); i++) {
        BslCid numericCid = (BslCid)(5500u + i);
        BslCid byOid = BSL_OBJ_GetCidFromOidBuff(kMtcOids[i], sizeof(kMtcOids[i]));
        BslOidString *byCid = BSL_OBJ_GetOID(numericCid);
#ifdef HITLS_PKI_MTC
        ASSERT_EQ(byOid, numericCid);
        ASSERT_TRUE(byCid != NULL);
#else
        ASSERT_EQ(byOid, BSL_CID_UNKNOWN);
        ASSERT_TRUE(byCid == NULL);
#endif
    }
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_OBJ_HASH_SLH_DSA_PROFILE_TC001
 * @title Verify the RFC 9909 HashSLH-DSA CID, OID, name, family and fixed digest mappings
 * @expect success
 */
/* BEGIN_CASE */
void SDV_BSL_OBJ_HASH_SLH_DSA_PROFILE_TC001()
{
    static const BslCid profiles[] = {
        BSL_CID_HASH_SLH_DSA_SHA2_128S_WITH_SHA256,    BSL_CID_HASH_SLH_DSA_SHA2_128F_WITH_SHA256,
        BSL_CID_HASH_SLH_DSA_SHA2_192S_WITH_SHA512,    BSL_CID_HASH_SLH_DSA_SHA2_192F_WITH_SHA512,
        BSL_CID_HASH_SLH_DSA_SHA2_256S_WITH_SHA512,    BSL_CID_HASH_SLH_DSA_SHA2_256F_WITH_SHA512,
        BSL_CID_HASH_SLH_DSA_SHAKE_128S_WITH_SHAKE128, BSL_CID_HASH_SLH_DSA_SHAKE_128F_WITH_SHAKE128,
        BSL_CID_HASH_SLH_DSA_SHAKE_192S_WITH_SHAKE256, BSL_CID_HASH_SLH_DSA_SHAKE_192F_WITH_SHAKE256,
        BSL_CID_HASH_SLH_DSA_SHAKE_256S_WITH_SHAKE256, BSL_CID_HASH_SLH_DSA_SHAKE_256F_WITH_SHAKE256,
    };
    static const BslCid hashes[] = {
        BSL_CID_SHA256,   BSL_CID_SHA256,   BSL_CID_SHA512,   BSL_CID_SHA512,   BSL_CID_SHA512,   BSL_CID_SHA512,
        BSL_CID_SHAKE128, BSL_CID_SHAKE128, BSL_CID_SHAKE256, BSL_CID_SHAKE256, BSL_CID_SHAKE256, BSL_CID_SHAKE256,
    };
    static const char *names[] = {
        "HASH-SLH-DSA-SHA2-128S-WITH-SHA256",    "HASH-SLH-DSA-SHA2-128F-WITH-SHA256",
        "HASH-SLH-DSA-SHA2-192S-WITH-SHA512",    "HASH-SLH-DSA-SHA2-192F-WITH-SHA512",
        "HASH-SLH-DSA-SHA2-256S-WITH-SHA512",    "HASH-SLH-DSA-SHA2-256F-WITH-SHA512",
        "HASH-SLH-DSA-SHAKE-128S-WITH-SHAKE128", "HASH-SLH-DSA-SHAKE-128F-WITH-SHAKE128",
        "HASH-SLH-DSA-SHAKE-192S-WITH-SHAKE256", "HASH-SLH-DSA-SHAKE-192F-WITH-SHAKE256",
        "HASH-SLH-DSA-SHAKE-256S-WITH-SHAKE256", "HASH-SLH-DSA-SHAKE-256F-WITH-SHAKE256",
    };
    static const uint8_t oidPrefix[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03};

    ASSERT_EQ(BSL_CID_HASH_SLH_DSA_SHA2_128S_WITH_SHA256, 2514);
    ASSERT_EQ(BSL_CID_HASH_SLH_DSA_SHAKE_256F_WITH_SHAKE256, 2525);
    for (uint32_t i = 0; i < sizeof(profiles) / sizeof(profiles[0]); i++) {
        BslOidString *oid = BSL_OBJ_GetOID(profiles[i]);
        ASSERT_TRUE(oid != NULL);
        ASSERT_EQ(oid->octetLen, sizeof(oidPrefix) + 1);
        ASSERT_EQ(memcmp(oid->octs, oidPrefix, sizeof(oidPrefix)), 0);
        ASSERT_EQ((uint8_t)oid->octs[sizeof(oidPrefix)], 0x23 + i);
        ASSERT_EQ(BSL_OBJ_GetCID(oid), profiles[i]);
        ASSERT_EQ(BSL_OBJ_GetCidFromOidBuff((const uint8_t *)oid->octs, oid->octetLen), profiles[i]);
        ASSERT_EQ(strcmp(BSL_OBJ_GetOidNameFromOid(oid), names[i]), 0);
        ASSERT_EQ(BSL_OBJ_GetAsymAlgIdFromSignId(profiles[i]), BSL_CID_SLH_DSA);
        int32_t hashId = BSL_CID_UNKNOWN;
        ASSERT_EQ(OBJ_GetHashIdFromSignId(profiles[i], &hashId), BSL_SUCCESS);
        ASSERT_EQ(hashId, hashes[i]);
    }
    ASSERT_EQ(BSL_OBJ_GetSignIdFromHashAndAsymId(BSL_CID_SLH_DSA, BSL_CID_SHA256), BSL_CID_UNKNOWN);
    ASSERT_EQ(BSL_OBJ_GetSignIdFromHashAndAsymId(BSL_CID_SLH_DSA, BSL_CID_SHA512), BSL_CID_UNKNOWN);
    ASSERT_EQ(BSL_OBJ_GetSignIdFromHashAndAsymId(BSL_CID_SLH_DSA, BSL_CID_SHAKE128), BSL_CID_UNKNOWN);
    ASSERT_EQ(BSL_OBJ_GetSignIdFromHashAndAsymId(BSL_CID_SLH_DSA, BSL_CID_SHAKE256), BSL_CID_UNKNOWN);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_OBJ_UNIQUE_CID_TC001
 * @title Verify that every registered OID maps to a unique numeric CID
 * @precon The built-in OID table is available.
 * @brief Check each registered CID against the allowed range and all subsequent entries.
 * @expect All CIDs are distinct and lie strictly between BSL_CID_UNKNOWN and BSL_CID_MAX.
 */
/* BEGIN_CASE */
void SDV_BSL_OBJ_UNIQUE_CID_TC001(void)
{
    for (uint32_t i = 0; i < g_tableSize; i++) {
        ASSERT_TRUE(g_oidTable[i].cid > BSL_CID_UNKNOWN && g_oidTable[i].cid < BSL_CID_MAX);
        for (uint32_t j = i + 1; j < g_tableSize; j++) {
            ASSERT_TRUE(g_oidTable[i].cid != g_oidTable[j].cid);
        }
    }
EXIT:
    return;
}
/* END_CASE */

#ifdef HITLS_BSL_OBJ_CUSTOM
STUB_DEFINE_RET3(int32_t, BSL_HASH_At, const BSL_HASH_Hash *, uintptr_t, uintptr_t *);
STUB_DEFINE_VOID1(BSL_SAL_Free, void *);

static int g_stubHashAtCnt = 0;
static int g_dupOidFreeCnt = 0;

static int32_t StubHashAtFoundOnSecondCall(const BSL_HASH_Hash *hash, uintptr_t key, uintptr_t *value)
{
    (void)hash;
    (void)key;
    g_stubHashAtCnt++;
    if (g_stubHashAtCnt == 1) {
        return BSL_INTERNAL_EXCEPTION;
    }
    if (value != NULL) {
        *value = 0;
    }
    return BSL_SUCCESS;
}

static void CountDupOidFree(void *ptr)
{
    if (ptr != NULL) {
        g_dupOidFreeCnt++;
    }
    get_real_BSL_SAL_Free()(ptr);
}
#endif

/**
 * @test UT_BSL_OBJ_CREATE_DUP_INSERT_TC001
 * @title Free the unused OID info when a concurrent insert is detected
 * @precon Custom OID support is enabled
 * @brief Simulate a missing OID at pre-check and a duplicate under the write lock.
 * @expect Creation succeeds and the OID bytes, name and info are freed.
 */
/* BEGIN_CASE */
void UT_BSL_OBJ_CREATE_DUP_INSERT_TC001(void)
{
#ifndef HITLS_BSL_OBJ_CUSTOM
    SKIP_TEST();
#else
    static char oidData[] = "\52\206\110\206\367\15\1\11\33";
    static char warmOid[] = "\52\206\110\206\367\15\1\11\34";

    BSL_OBJ_FreeHashTable();
    ASSERT_EQ(BSL_OBJ_Create(warmOid, sizeof(warmOid), "WARM-OID", BSL_CID_MAX + 2), BSL_SUCCESS);
    g_stubHashAtCnt = 0;
    g_dupOidFreeCnt = 0;
    STUB_REPLACE(BSL_HASH_At, StubHashAtFoundOnSecondCall);
    STUB_REPLACE(BSL_SAL_Free, CountDupOidFree);
    ASSERT_EQ(BSL_OBJ_Create(oidData, sizeof(oidData), "DUP-OID", BSL_CID_MAX + 1), BSL_SUCCESS);
    ASSERT_EQ(g_stubHashAtCnt, 2);
    ASSERT_EQ(g_dupOidFreeCnt, 3);
EXIT:
    STUB_RESTORE(BSL_SAL_Free);
    STUB_RESTORE(BSL_HASH_At);
    BSL_OBJ_FreeHashTable();
#endif
}
/* END_CASE */
