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
#include "hitls_pki_ocsp.h"
#include "hitls_ocsp_local.h"
#include "hitls_x509_local.h"
#include "hitls_pki_errno.h"
#include "test.h"
#include "crypto_test_util.h"
#include "bsl_list.h"
#include "bsl_asn1.h"
#include "bsl_params.h"
#include "bsl_obj.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_codecs.h"
#include "crypt_params_key.h"
#include "crypt_errno.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_x509.h"
#include "hitls_pki_utils.h"
#include "stub_utils.h"

STUB_DEFINE_RET5(int32_t, BSL_ASN1_EncodeTemplate, BSL_ASN1_Template *, BSL_ASN1_Buffer *, uint32_t,
    uint8_t **, uint32_t *);

static int32_t FailTbs(BSL_ASN1_Template *templ, BSL_ASN1_Buffer *asns, uint32_t count,
    uint8_t **out, uint32_t *len)
{
    int32_t ret;
    /* 4 fields: response [1] ID, GeneralizedTime (0x18), list (0x30), and extensions. */
    if (count == 4 && asns[0].tag == 0xa1 && asns[1].tag == 0x18 && asns[2].tag == 0x30) {
        g_injected = true;
        return BSL_MALLOC_FAIL;
    }
    STUB_RESTORE(BSL_ASN1_EncodeTemplate);
    ret = BSL_ASN1_EncodeTemplate(templ, asns, count, out, len);
    STUB_REPLACE(BSL_ASN1_EncodeTemplate, FailTbs);
    return ret;
}

/* 2026-10-26 12:00:00 UTC: reference thisUpdate and signing time. */
static const BSL_TIME g_thisUpdate = {.year = 2026, .month = 10, .day = 26, .hour = 12};

static bool NewBasic(HITLS_X509_Cert *cert, HITLS_OCSP_BasicResp **basic)
{
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_OCSP_CertId *id = NULL;
    HITLS_OCSP_SingleResp *single = NULL;
    bool success = false;

    *basic = HITLS_OCSP_BasicRespNew();
    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(*basic != NULL && md != NULL);
    id = HITLS_OCSP_CertIdNewFromCert(md, cert, cert);
    ASSERT_TRUE(id != NULL);
    single = HITLS_OCSP_SingleRespNew(id, HITLS_OCSP_CERT_STATUS_GOOD, &g_thisUpdate);
    ASSERT_TRUE(single != NULL);
    id = NULL;
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(*basic, HITLS_OCSP_BASICRESP_ADD_RESP, single, sizeof(single)), 0);
    single = NULL;
    success = true;
EXIT:
    HITLS_OCSP_SingleRespFree(single);
    HITLS_OCSP_CertIdFree(id);
    CRYPT_EAL_MdFreeCtx(md);
    return success;
}

#define CERT_RSA "../testdata/cert/asn1/cms/signeddata/chain/root_ca.crt"
#define KEY_RSA "../testdata/cert/asn1/cms/signeddata/chain/root_ca.key"

static int NewId(const char *certFile, HITLS_OCSP_CertId **id)
{
    HITLS_X509_Cert *cert = NULL;
    CRYPT_EAL_MdCtx *md = NULL;
    int ret = 1;

    *id = NULL;
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(md != NULL);
    *id = HITLS_OCSP_CertIdNewFromCert(md, cert, cert);
    ASSERT_TRUE(*id != NULL);
    ret = 0;

EXIT:
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_MdFreeCtx(md);
    return ret;
}

static int NewSingle(int status, HITLS_OCSP_SingleResp **single)
{
    HITLS_OCSP_CertId *id = NULL;
    int ret = 1;

    *single = NULL;
    ASSERT_EQ(NewId(CERT_RSA, &id), 0);
    *single = HITLS_OCSP_SingleRespNew(id, status, &g_thisUpdate);
    ASSERT_TRUE(*single != NULL);
    id = NULL;
    ret = 0;

EXIT:
    HITLS_OCSP_CertIdFree(id);
    return ret;
}

STUB_DEFINE_RET1(int32_t, BSL_SAL_SysTimeGet, BSL_TIME *);
static uint8_t g_clockMinute;

static int32_t FixedTime(BSL_TIME *time)
{
    *time = g_thisUpdate;
    time->minute = g_clockMinute;
    return 0;
}

/* Read the public DER envelope, returning borrowed ResponseData and signature fields. */
static bool ResponseParts(BSL_Buffer der, BSL_Buffer *tbs, BSL_Buffer *signature)
{
    BSL_Buffer outer = {0}, wrapper = {0}, bytes = {0}, value = {0}, basic = {0};
    uint8_t tag = 0;
    bool success = false;

    ASSERT_TRUE(ReadTlv(&der, &tag, &outer));
    ASSERT_TRUE(ReadTlv(&outer, &tag, &value)); /* responseStatus */
    ASSERT_TRUE(ReadTlv(&outer, &tag, &wrapper));
    ASSERT_TRUE(ReadTlv(&wrapper, &tag, &bytes));
    ASSERT_TRUE(ReadTlv(&bytes, &tag, &value)); /* responseType OID */
    ASSERT_TRUE(ReadTlv(&bytes, &tag, &value)); /* OCTET STRING */
    ASSERT_TRUE(ReadTlv(&value, &tag, &basic));
    ASSERT_TRUE(ReadTlv(&basic, &tag, tbs));
    *signature = basic;
    success = true;
EXIT:
    return success;
}

static bool CheckResponseDer(BSL_Buffer der, Hex *expectedAlg, HITLS_X509_Cert *cert, int flags)
{
    BSL_Buffer tbs = {0}, sig = {0}, rid = {0}, value = {0}, dn = {0};
    BSL_Buffer certDer = {0}, certificate = {0}, certTbs = {0}, spki = {0}, wrapper = {0};
    BSL_Buffer cursor = {0};
    uint8_t hash[20]; /* SHA-1 ResponderID length. */
    uint32_t hashLen = sizeof(hash), i, length;
    uint8_t tag = 0, *start;
    bool success = false;

    ASSERT_TRUE(ResponseParts(der, &tbs, &sig));
    ASSERT_TRUE(ReadTlv(&tbs, &tag, &rid));
    ASSERT_EQ(tag, (flags & HITLS_OCSP_SIGN_RESPID_BYKEY) ? 0xa2 : 0xa1); /* byKey [2] or byName [1]. */
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &certDer), 0);
    if (flags & HITLS_OCSP_SIGN_RESPID_BYKEY) {
        cursor = certDer;
        ASSERT_TRUE(ReadTlv(&cursor, &tag, &certificate));
        ASSERT_TRUE(ReadTlv(&certificate, &tag, &certTbs));
        ASSERT_TRUE(ReadTlv(&certTbs, &tag, &value));
        if (tag == 0xa0) { /* Explicit certificate version precedes serialNumber. */
            ASSERT_TRUE(ReadTlv(&certTbs, &tag, &value));
        }
        for (i = 0; i < 4; i++) { /* signature, issuer, validity, subject */
            ASSERT_TRUE(ReadTlv(&certTbs, &tag, &value));
        }
        ASSERT_TRUE(ReadTlv(&certTbs, &tag, &spki));
        ASSERT_TRUE(ReadTlv(&spki, &tag, &value)); /* public-key AlgorithmIdentifier */
        ASSERT_TRUE(ReadTlv(&spki, &tag, &value));
        ASSERT_EQ(tag, 3); /* BIT STRING; first value byte is unused-bit count. */
        ASSERT_TRUE(value.dataLen > 1);
        ASSERT_EQ(CRYPT_EAL_Md(CRYPT_MD_SHA1, value.data + 1, value.dataLen - 1, hash, &hashLen), 0);
        ASSERT_TRUE(ReadTlv(&rid, &tag, &value));
        ASSERT_COMPARE("ResponderID key hash", value.data, value.dataLen, hash, hashLen);
    } else {
        ASSERT_EQ(HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ENCODE_SUBJECT_DN, &dn, sizeof(BSL_Buffer *)), 0);
        ASSERT_COMPARE("ResponderID name", rid.data, rid.dataLen, dn.data, dn.dataLen);
    }
    ASSERT_TRUE(ReadTlv(&tbs, &tag, &value));
    ASSERT_EQ(tag, 24); /* GeneralizedTime */
    /* 15 bytes: DER GeneralizedTime YYYYMMDDHHMMSSZ, excluding the terminating NUL. */
    ASSERT_COMPARE("producedAt", value.data, value.dataLen, "20261026120000Z", 15);
    start = sig.data;
    length = sig.dataLen;
    ASSERT_TRUE(ReadTlv(&sig, &tag, &value));
    length -= sig.dataLen;
    ASSERT_COMPARE("signatureAlgorithm", start, length, expectedAlg->x, expectedAlg->len);
    ASSERT_TRUE(ReadTlv(&sig, &tag, &value)); /* signature BIT STRING */
    if (flags & HITLS_OCSP_SIGN_NOCERTS) {
        ASSERT_EQ(sig.dataLen, 0);
    } else {
        ASSERT_TRUE(ReadTlv(&sig, &tag, &wrapper));
        ASSERT_EQ(tag, 0xa0); /* Embedded certificate list [0]. */
        ASSERT_TRUE(ReadTlv(&wrapper, &tag, &value));
        ASSERT_COMPARE("embedded signer", value.data, value.dataLen, certDer.data, certDer.dataLen);
    }
    success = true;
EXIT:
    BSL_SAL_Free(dn.data);
    BSL_SAL_Free(certDer.data);
    return success;
}
/* END_HEADER */

/**
 * @test SDV_PKI_OCSP_SINGLE_RESP_CREATE_TC001
 * @brief Create each status and copy the caller time.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SINGLE_RESP_CREATE_TC001(void)
{
    HITLS_OCSP_SingleResp *good = NULL, *revoked = NULL, *unknown = NULL;
    HITLS_OCSP_CertId *id = NULL, *expectedId = NULL, *borrowed = NULL;
    BSL_TIME when = g_thisUpdate, out = {0};
    int32_t status = -1;

    TestMemInit();

    ASSERT_EQ(NewId(CERT_RSA, &id), 0);

    good = HITLS_OCSP_SingleRespNew(id, HITLS_OCSP_CERT_STATUS_GOOD, &when);
    ASSERT_TRUE(good != NULL);
    expectedId = id;
    id = NULL;
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(good, HITLS_OCSP_SINGLERESP_GET_CERT_STATUS, &status, sizeof(status)), 0);
    ASSERT_EQ(status, HITLS_OCSP_CERT_STATUS_GOOD);

    ASSERT_EQ(NewSingle(HITLS_OCSP_CERT_STATUS_REVOKED, &revoked), 0);

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(revoked, HITLS_OCSP_SINGLERESP_GET_CERT_STATUS, &status, sizeof(status)), 0);
    ASSERT_EQ(status, HITLS_OCSP_CERT_STATUS_REVOKED);

    ASSERT_EQ(NewSingle(HITLS_OCSP_CERT_STATUS_UNKNOWN, &unknown), 0);

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(unknown, HITLS_OCSP_SINGLERESP_GET_CERT_STATUS, &status, sizeof(status)), 0);
    ASSERT_EQ(status, HITLS_OCSP_CERT_STATUS_UNKNOWN);

    /* Check shared ownership and time-copy behavior once. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(good, HITLS_OCSP_SINGLERESP_GET_CERTID, &borrowed, sizeof(borrowed)), 0);
    ASSERT_TRUE(borrowed == expectedId);

    when.minute = 1;
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(good, HITLS_OCSP_SINGLERESP_GET_THIS_UPDATE, &out, sizeof(out)), 0);
    ASSERT_COMPARE("thisUpdate", &out, sizeof(out), &g_thisUpdate, sizeof(g_thisUpdate));
    HITLS_OCSP_SingleRespFree(NULL);

EXIT:
    HITLS_OCSP_SingleRespFree(good);
    HITLS_OCSP_SingleRespFree(revoked);
    HITLS_OCSP_SingleRespFree(unknown);
    HITLS_OCSP_CertIdFree(id);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_SINGLE_RESP_CREATE_TC002
 * @brief Reject invalid constructor input without taking ownership.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SINGLE_RESP_CREATE_TC002(void)
{
    HITLS_OCSP_SingleResp *single = NULL;
    HITLS_OCSP_CertId *id = NULL;

    TestMemInit();

    ASSERT_EQ(NewId(CERT_RSA, &id), 0);

    /* 3 is outside the GOOD/REVOKED/UNKNOWN status enumeration. */
    single = HITLS_OCSP_SingleRespNew(id, 3, &g_thisUpdate);
    ASSERT_TRUE(single == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_INVALID_PARAM);

EXIT:
    /* Only a failed constructor leaves the CertID with the caller. */
    if (single == NULL) {
        HITLS_OCSP_CertIdFree(id);
    }
    HITLS_OCSP_SingleRespFree(single);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_SINGLE_RESP_CREATE_TC003
 * @brief Reject invalid constructor input without taking ownership.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SINGLE_RESP_CREATE_TC003(void)
{
    HITLS_OCSP_SingleResp *single = NULL;
    HITLS_OCSP_CertId *id = NULL;
    BSL_TIME when = g_thisUpdate;

    TestMemInit();

    ASSERT_EQ(NewId(CERT_RSA, &id), 0);

    single = HITLS_OCSP_SingleRespNew(id, HITLS_OCSP_CERT_STATUS_GOOD, NULL);
    ASSERT_TRUE(single == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_NULL_POINTER);

    when.month = 13; /* Invalid calendar month. */
    single = HITLS_OCSP_SingleRespNew(id, HITLS_OCSP_CERT_STATUS_GOOD, &when);
    ASSERT_TRUE(single == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_INVALID_PARAM);

    /* An all-zero calendar value is invalid; the caller retains the CertID. */
    when = (BSL_TIME){0};
    single = HITLS_OCSP_SingleRespNew(id, HITLS_OCSP_CERT_STATUS_GOOD, &when);
    ASSERT_TRUE(single == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_INVALID_PARAM);

EXIT:
    /* Only a failed constructor leaves the CertID with the caller. */
    if (single == NULL) {
        HITLS_OCSP_CertIdFree(id);
    }
    HITLS_OCSP_SingleRespFree(single);
    BSL_ERR_ClearError();
}
/* END_CASE */



/**
 * @test SDV_PKI_OCSP_SET_NEXT_UPDATE_TC001
 * @brief Check nextUpdate ordering and calendar validity.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SET_NEXT_UPDATE_TC001(int offset)
{
    HITLS_OCSP_SingleResp *single = NULL;
    BSL_TIME when = g_thisUpdate, out = {0};

    TestMemInit();

    ASSERT_EQ(NewSingle(HITLS_OCSP_CERT_STATUS_REVOKED, &single), 0);

    when.second = offset;
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_NEXT_UPDATE, &when, sizeof(when)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_NEXT_UPDATE, &out, sizeof(out)), 0);
    ASSERT_COMPARE("nextUpdate", &out, sizeof(out), &when, sizeof(when));

EXIT:
    HITLS_OCSP_SingleRespFree(single);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_SET_NEXT_UPDATE_TC002
 * @brief Check nextUpdate ordering and calendar validity.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SET_NEXT_UPDATE_TC002(void)
{
    HITLS_OCSP_SingleResp *single = NULL;
    BSL_TIME when = g_thisUpdate, out = {0};

    TestMemInit();

    ASSERT_EQ(NewSingle(HITLS_OCSP_CERT_STATUS_REVOKED, &single), 0);

    when.hour = 11; when.minute = 59; when.second = 59; /* 11:59:59: one second before thisUpdate. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_NEXT_UPDATE, &when, sizeof(when)),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_NEXT_UPDATE, &out, sizeof(out)),
        HITLS_OCSP_ERR_FIELD_NOT_PRESENT);

    when.month = 13; /* 13: invalid month, outside 1..12. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_NEXT_UPDATE, &when, sizeof(when)),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_NEXT_UPDATE, &out, sizeof(out)),
        HITLS_OCSP_ERR_FIELD_NOT_PRESENT);

EXIT:
    HITLS_OCSP_SingleRespFree(single);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_SET_REV_REASON_TC001
 * @brief Set only defined revocation reasons.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SET_REV_REASON_TC001(void)
{
    HITLS_OCSP_SingleResp *single = NULL;
    /* 2026-10-26 11:00:00 UTC: one hour before thisUpdate. */
    BSL_TIME when = {.year = 2026, .month = 10, .day = 26, .hour = 11};
    int reason = 0, out = 0;

    TestMemInit();

    ASSERT_EQ(NewSingle(HITLS_OCSP_CERT_STATUS_REVOKED, &single), 0);

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &when, sizeof(when)), 0);

    reason = 0;
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, sizeof(out)), 0);
    ASSERT_EQ(out, reason);

    reason = 1;
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, sizeof(out)), 0);
    ASSERT_EQ(out, reason);

    reason = 2; /* 2: cACompromise. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, sizeof(out)), 0);
    ASSERT_EQ(out, reason);

    reason = 3; /* 3: affiliationChanged. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, sizeof(out)), 0);
    ASSERT_EQ(out, reason);

    reason = 4; /* 4: superseded. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, sizeof(out)), 0);
    ASSERT_EQ(out, reason);

    reason = 5; /* 5: cessationOfOperation. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, sizeof(out)), 0);
    ASSERT_EQ(out, reason);

    reason = 6; /* 6: certificateHold. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, sizeof(out)), 0);
    ASSERT_EQ(out, reason);

    reason = 8; /* 8: removeFromCRL. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, sizeof(out)), 0);
    ASSERT_EQ(out, reason);

    reason = 9; /* 9: privilegeWithdrawn. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, sizeof(out)), 0);
    ASSERT_EQ(out, reason);

    reason = 10; /* 10: aACompromise. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, sizeof(out)), 0);
    ASSERT_EQ(out, reason);

EXIT:
    HITLS_OCSP_SingleRespFree(single);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_SET_REV_REASON_TC002
 * @brief Set only defined revocation reasons.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SET_REV_REASON_TC002(void)
{
    HITLS_OCSP_SingleResp *single = NULL;
    /* 2026-10-26 11:00:00 UTC: one hour before thisUpdate. */
    BSL_TIME when = {.year = 2026, .month = 10, .day = 26, .hour = 11};
    int out = 0;
    int reason = 0;

    TestMemInit();

    ASSERT_EQ(NewSingle(HITLS_OCSP_CERT_STATUS_REVOKED, &single), 0);

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &when, sizeof(when)), 0);

    reason = -1; /* Undefined revocation-reason value. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON,
        &out, sizeof(out)), HITLS_OCSP_ERR_FIELD_NOT_PRESENT);

    reason = 7; /* Undefined revocation-reason value. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON,
        &out, sizeof(out)), HITLS_OCSP_ERR_FIELD_NOT_PRESENT);

    reason = 11; /* Undefined revocation-reason value. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON,
        &reason, sizeof(reason)), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON,
        &out, sizeof(out)), HITLS_OCSP_ERR_FIELD_NOT_PRESENT);

EXIT:
    HITLS_OCSP_SingleRespFree(single);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_SINGLE_RESP_GET_TC001
 * @brief Leave absent-field outputs unchanged.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SINGLE_RESP_GET_TC001(void)
{
    HITLS_OCSP_SingleResp *single = NULL;
    BSL_TIME out = {0}, before = {0};
    int32_t reason = -1; /* -1: sentinel outside the defined revocation reasons. */

    TestMemInit();

    ASSERT_EQ(NewSingle(HITLS_OCSP_CERT_STATUS_GOOD, &single), 0);

    memset(&out, 0xa5, sizeof(out)); /* Sentinel for unchanged output. */
    before = out;
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_NEXT_UPDATE, &out, sizeof(BSL_TIME)),
        HITLS_OCSP_ERR_FIELD_NOT_PRESENT);
    ASSERT_COMPARE("unchanged output", &out, sizeof(out), &before, sizeof(before));

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_TIME, &out, sizeof(BSL_TIME)),
        HITLS_OCSP_ERR_FIELD_NOT_PRESENT);
    ASSERT_COMPARE("unchanged output", &out, sizeof(out), &before, sizeof(before));

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &reason, sizeof(reason)),
        HITLS_OCSP_ERR_FIELD_NOT_PRESENT);
    ASSERT_EQ(reason, -1); /* -1: the absent-field query must preserve the sentinel. */

EXIT:
    HITLS_OCSP_SingleRespFree(single);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_SINGLE_RESP_GET_TC002
 * @brief Reject NULL and incorrect fixed-size buffers in an OpenSSL response.
 * OpenSSL signs a revoked entry with keyCompromise, thisUpdate, nextUpdate and revocationTime.
 * The issuer signs the response; no certificates are embedded.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SINGLE_RESP_GET_TC002(Hex *der)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_SingleResp *single = NULL;
    /* 64 bytes: aligned output buffer with spare bytes for oversized-length checks. */
    union { BSL_TIME time; void *ptr; uint8_t bytes[64]; } out = {0}, before = {0};

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(basic, 0, &single), 0);

    memset(&out, 0xa5, sizeof(out)); /* Sentinel, aligned for every tested output type. */
    before = out;
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_CERTID, &out, 0),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_CERTID, &out,
        sizeof(HITLS_OCSP_CertId *) - 1), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_CERTID, &out,
        sizeof(HITLS_OCSP_CertId *) + 1), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_CERTID, NULL, sizeof(HITLS_OCSP_CertId *)),
        HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_COMPARE("unchanged output", &out, sizeof(out), &before, sizeof(before));

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_CERT_STATUS, &out, 0),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_CERT_STATUS, &out, sizeof(uint8_t)),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_CERT_STATUS, &out, sizeof(int32_t) - 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_CERT_STATUS, &out, sizeof(int32_t) + 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_CERT_STATUS, NULL, sizeof(int32_t)),
        HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_COMPARE("unchanged output", &out, sizeof(out), &before, sizeof(before));

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_THIS_UPDATE, &out, 0),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_THIS_UPDATE, &out, sizeof(BSL_TIME) - 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_THIS_UPDATE, &out, sizeof(BSL_TIME) + 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_THIS_UPDATE, NULL, sizeof(BSL_TIME)),
        HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_COMPARE("unchanged output", &out, sizeof(out), &before, sizeof(before));

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_NEXT_UPDATE, &out, 0),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_NEXT_UPDATE, &out, sizeof(BSL_TIME) - 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_NEXT_UPDATE, &out, sizeof(BSL_TIME) + 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_NEXT_UPDATE, NULL, sizeof(BSL_TIME)),
        HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_COMPARE("unchanged output", &out, sizeof(out), &before, sizeof(before));

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_TIME, &out, 0),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_TIME, &out, sizeof(BSL_TIME) - 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_TIME, &out, sizeof(BSL_TIME) + 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_TIME, NULL, sizeof(BSL_TIME)),
        HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_COMPARE("unchanged output", &out, sizeof(out), &before, sizeof(before));

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, 0),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, sizeof(int32_t) - 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &out, sizeof(int32_t) + 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, NULL, sizeof(int32_t)),
        HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_COMPARE("unchanged output", &out, sizeof(out), &before, sizeof(before));

EXIT:
    HITLS_OCSP_RespFree(resp); /* basic and single are borrowed from resp. */
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_SINGLE_RESP_SET_TC001
 * @brief Set revocationTime and read back the complete time structure.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SINGLE_RESP_SET_TC001(void)
{
    HITLS_OCSP_SingleResp *single = NULL;
    BSL_TIME when = g_thisUpdate, out = {0};

    TestMemInit();

    ASSERT_EQ(NewSingle(HITLS_OCSP_CERT_STATUS_REVOKED, &single), 0);

    when.hour = 11; /* 11:00 UTC: revocation one hour before thisUpdate. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &when, sizeof(when)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_TIME, &out, sizeof(out)), 0);
    ASSERT_COMPARE("revocationTime", &out, sizeof(out), &when, sizeof(when));

EXIT:
    HITLS_OCSP_SingleRespFree(single);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_SINGLE_RESP_SET_TC002
 * @brief Reject NULL and incorrect fixed-size buffers.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SINGLE_RESP_SET_TC002(void)
{
    HITLS_OCSP_SingleResp *single = NULL;
    /* 2026-10-26 13:00:00 UTC: one hour after the reference thisUpdate. */
    BSL_TIME when = {.year = 2026, .month = 10, .day = 26, .hour = 13}, outTime = {0};
    int32_t reason = 1; /* keyCompromise */
    int32_t outReason = 0;
    /* 64 bytes: aligned output buffer with spare bytes for oversized-length checks. */
    union { BSL_TIME time; void *ptr; uint8_t bytes[64]; } out = {0};

    TestMemInit();

    ASSERT_EQ(NewSingle(HITLS_OCSP_CERT_STATUS_REVOKED, &single), 0);

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_NEXT_UPDATE, &when, sizeof(when)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &when, sizeof(when)), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON, &reason,
        sizeof(reason)), 0);

    memset(&out, 0xa5, sizeof(out)); /* Sentinel, aligned for every tested output type. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_NEXT_UPDATE, &out, 0),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_NEXT_UPDATE, &out, sizeof(BSL_TIME) - 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_NEXT_UPDATE, &out, sizeof(BSL_TIME) + 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_NEXT_UPDATE, NULL, sizeof(BSL_TIME)),
        HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_NEXT_UPDATE, &outTime, sizeof(BSL_TIME)), 0);
    ASSERT_COMPARE("retained field", &outTime, sizeof(BSL_TIME), &when, sizeof(BSL_TIME));

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &out, 0),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &out, sizeof(BSL_TIME) - 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &out, sizeof(BSL_TIME) + 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, NULL, sizeof(BSL_TIME)),
        HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_TIME, &outTime,
        sizeof(BSL_TIME)), 0);
    ASSERT_COMPARE("retained field", &outTime, sizeof(BSL_TIME), &when, sizeof(BSL_TIME));

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON, &out, 0),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON, &out, sizeof(int32_t) - 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON, &out, sizeof(int32_t) + 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON, NULL, sizeof(int32_t)),
        HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &outReason,
        sizeof(int32_t)), 0);
    ASSERT_COMPARE("retained field", &outReason, sizeof(int32_t), &reason, sizeof(int32_t));

EXIT:
    HITLS_OCSP_SingleRespFree(single);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_SINGLE_RESP_SET_TC003
 * @brief Reject revocation fields on non-revoked entries.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_SINGLE_RESP_SET_TC003(int status)
{
    HITLS_OCSP_SingleResp *single = NULL;
    /* 2026-10-26 11:00:00 UTC: one hour before thisUpdate. */
    BSL_TIME when = {.year = 2026, .month = 10, .day = 26, .hour = 11};
    int32_t reason = 1, actual = 0; /* keyCompromise */

    TestMemInit();

    ASSERT_EQ(NewSingle(status, &single), 0);

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &when, sizeof(when)),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_REASON, &reason, sizeof(reason)),
        HITLS_OCSP_ERR_INVALID_PARAM);

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_TIME, &when, sizeof(when)),
        HITLS_OCSP_ERR_FIELD_NOT_PRESENT);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_REASON, &reason, sizeof(reason)),
        HITLS_OCSP_ERR_FIELD_NOT_PRESENT);

    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_CERT_STATUS, &actual, sizeof(actual)), 0);
    ASSERT_EQ(actual, status);

EXIT:
    HITLS_OCSP_SingleRespFree(single);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_TIME_ROUND_TRIP_TC001
 * @brief Keep four event times distinct and producedAt stable after signing.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_TIME_ROUND_TRIP_TC001(Hex *expectedTbs)
{
    HITLS_OCSP_CertId *id = NULL;
    HITLS_OCSP_SingleResp *single = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_X509_Cert *cert = NULL;
    CRYPT_EAL_PkeyCtx *key = NULL;
    /* 2026-10-26 11:59:00 UTC: thisUpdate is one minute before signing. */
    BSL_TIME when = {.year = 2026, .month = 10, .day = 26, .hour = 11, .minute = 59};
    BSL_Buffer der = {0}, again = {0}, tbs = {0}, sig = {0};

    TestMemInit();

    ASSERT_EQ(TestRandInit(), 0);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, KEY_RSA, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_RSA, &cert), 0);
    ASSERT_EQ(NewId(CERT_RSA, &id), 0);

    single = HITLS_OCSP_SingleRespNew(id, HITLS_OCSP_CERT_STATUS_REVOKED, &when);
    ASSERT_TRUE(single != NULL);
    id = NULL;

    when.minute = 0; /* Revocation at 11:00, one hour before signing. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &when, sizeof(when)), 0);

    when.hour = 13; /* nextUpdate one hour after signing. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_NEXT_UPDATE, &when, sizeof(when)), 0);

    basic = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(basic != NULL);

    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_ADD_RESP, single, sizeof(single)), 0);
    single = NULL;

    g_clockMinute = 0;
    STUB_REPLACE(BSL_SAL_SysTimeGet, FixedTime);
    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, basic, 0), 0);

    resp = HITLS_OCSP_RespNew(HITLS_OCSP_RESP_STATUS_SUCCESSFUL, basic);
    ASSERT_TRUE(resp != NULL);
    basic = NULL;

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, resp, &der), 0);

    g_clockMinute = 2; /* Advance the clock by 120 seconds after signing. */
    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, resp, &again), 0);
    ASSERT_COMPARE("stable encoding", der.data, der.dataLen, again.data, again.dataLen);

    ASSERT_TRUE(ResponseParts(der, &tbs, &sig));
    ASSERT_COMPARE("TBS content", tbs.data, tbs.dataLen, expectedTbs->x, expectedTbs->len);

EXIT:
    STUB_RESTORE(BSL_SAL_SysTimeGet);
    HITLS_OCSP_CertIdFree(id);
    HITLS_OCSP_SingleRespFree(single);
    if (resp == NULL) {
        HITLS_OCSP_BasicRespFree(basic);
    }
    HITLS_OCSP_RespFree(resp);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_SAL_Free(der.data);
    BSL_SAL_Free(again.data);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_ADD_ITEM_TC001
 * @brief Append entries in order and transfer ownership.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_ADD_ITEM_TC001(void)
{
    HITLS_OCSP_SingleResp *single = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_SingleResp *first = NULL, *second = NULL, *out = NULL;
    uint32_t count = 0;
    HITLS_OCSP_CertId *id = NULL;

    TestMemInit();

    basic = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(basic != NULL);

    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespCount(basic, &count), 0);
    ASSERT_EQ(count, 0);

    ASSERT_EQ(NewSingle(HITLS_OCSP_CERT_STATUS_GOOD, &single), 0);
    first = single;
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_ADD_RESP, single, sizeof(single)), 0);
    single = NULL;

    ASSERT_EQ(NewId("../testdata/cert/ocsp/c01-h0-rootca.cert.pem", &id), 0);

    single = HITLS_OCSP_SingleRespNew(id, HITLS_OCSP_CERT_STATUS_UNKNOWN, &g_thisUpdate);
    ASSERT_TRUE(single != NULL);
    id = NULL;
    second = single;
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_ADD_RESP, single, sizeof(single)), 0);
    single = NULL;

    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespCount(basic, &count), 0);
    ASSERT_EQ(count, 2); /* 2: both inserted entries must remain in the list. */

    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(basic, 0, &out), 0);
    ASSERT_TRUE(out == first);

    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(basic, 1, &out), 0);
    ASSERT_TRUE(out == second);
    HITLS_OCSP_BasicRespFree(NULL);

EXIT:
    HITLS_OCSP_CertIdFree(id);
    HITLS_OCSP_SingleRespFree(single);
    HITLS_OCSP_BasicRespFree(basic);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_ADD_ITEM_TC002
 * @brief Observe the last accepted and first rejected entry.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_ADD_ITEM_TC002(void)
{
    HITLS_OCSP_SingleResp *single = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    uint32_t i, count = 0;

    TestMemInit();

    basic = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(basic != NULL);

    /* 1024 entries are allowed; iteration 1024 attempts the first excess entry. */
    for (i = 0; i < 1025; i++) {
        ASSERT_EQ(NewSingle(HITLS_OCSP_CERT_STATUS_GOOD, &single), 0);

        /* 1024: maximum accepted entry count; the next insertion must fail. */
        if (i < 1024) {
            ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_ADD_RESP, single, sizeof(single)), 0);
            single = NULL;
        } else {
            ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_ADD_RESP, single, sizeof(single)),
                HITLS_OCSP_ERR_SINGLE_RESP_COUNT_EXCEEDED);
        }

        /* 1023 and 1024: zero-based indices of the last accepted and first rejected insertions. */
        if (i == 1023 || i == 1024) {
            ASSERT_EQ(HITLS_OCSP_BasicRespGetRespCount(basic, &count), 0);

            /* 1024: the list stays at its limit after the excess insertion is rejected. */
            ASSERT_EQ(count, 1024);
        }
    }

EXIT:
    HITLS_OCSP_SingleRespFree(single);
    HITLS_OCSP_BasicRespFree(basic);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_GET_ITEM_TC002
 * @brief Reject out-of-range indexes in a two-entry response.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_GET_ITEM_TC002(Hex *der)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_SingleResp *out = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    /* 2: first invalid zero-based index for this two-entry input. */
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(basic, 2, &out), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(out == NULL);

    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(basic, UINT32_MAX, &out), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(out == NULL);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_FIND_TC002
 * @brief Find by CertID content independent of address and order.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_FIND_TC002(Hex *der, Hex *queries, int indexA, int indexB)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_Resp *queryResp = NULL;
    HITLS_OCSP_BasicResp *queryBasic = NULL;
    HITLS_OCSP_SingleResp *entry = NULL, *found = NULL, *expected = NULL;
    HITLS_OCSP_CertId *id = NULL, *foundId = NULL;
    int32_t status = 0;
    uint32_t i;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)queries, &queryResp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(queryResp, HITLS_OCSP_RESP_GET_BASIC, &queryBasic, sizeof(queryBasic)), 0);
    for (i = 0; i < 2; i++) { /* Query A and B, independently allocated from the target entries. */
        ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(queryBasic, i, &entry), 0);
        ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(entry, HITLS_OCSP_SINGLERESP_GET_CERTID, &id, sizeof(id)), 0);
        ASSERT_EQ(HITLS_OCSP_BasicRespFindResp(basic, id, &found), 0);
        ASSERT_TRUE(found != entry);

        /* Return the original container entry, with the queried CertID content. */
        ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(basic, i == 0 ? indexA : indexB, &expected), 0);
        ASSERT_TRUE(found == expected);
        ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(found, HITLS_OCSP_SINGLERESP_GET_CERTID,
            &foundId, sizeof(foundId)), 0);
        ASSERT_EQ(HITLS_OCSP_CertIdCmp(foundId, id), 0);

        ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(found, HITLS_OCSP_SINGLERESP_GET_CERT_STATUS, &status, sizeof(status)), 0);
        ASSERT_EQ(status, i == 0 ? HITLS_OCSP_CERT_STATUS_GOOD : HITLS_OCSP_CERT_STATUS_UNKNOWN);
    }

EXIT:
    HITLS_OCSP_RespFree(queryResp);
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_FIND_TC003
 * @brief Reject each mismatching CertID field using parsed inputs.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_FIND_TC003(Hex *der, Hex *query)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_Resp *queryResp = NULL;
    HITLS_OCSP_BasicResp *queryBasic = NULL;
    HITLS_OCSP_SingleResp *entry = NULL, *found = NULL;
    HITLS_OCSP_CertId *id = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)query, &queryResp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(queryResp, HITLS_OCSP_RESP_GET_BASIC, &queryBasic, sizeof(queryBasic)), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(queryBasic, 0, &entry), 0);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(entry, HITLS_OCSP_SINGLERESP_GET_CERTID, &id, sizeof(id)), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespFindResp(basic, id, &found), HITLS_OCSP_ERR_CERTID_NOT_FOUND);
    ASSERT_TRUE(found == NULL);

EXIT:
    HITLS_OCSP_RespFree(queryResp);
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_NONCE_TC001
 * @brief Copy minimum and maximum nonce lengths, then replace the stored value.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_NONCE_TC001(void)
{
    HITLS_OCSP_BasicResp *basic = NULL;
    uint8_t nonce[128]; /* Maximum accepted nonce length. */
    BSL_Buffer out = {0};
    uint32_t i;

    TestMemInit();

    basic = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(basic != NULL);
    for (i = 0; i < sizeof(nonce); i++) {
        nonce[i] = (uint8_t)i;
    }
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_SET_NONCE, nonce, 1), 0);

    nonce[0] = 0xff; /* Mutating caller storage must not change the copied nonce. */
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_GET_NONCE, &out, sizeof(out)), 0);
    ASSERT_EQ(out.dataLen, 1);
    ASSERT_EQ(out.data[0], 0);

    nonce[0] = 0;
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_SET_NONCE, nonce, sizeof(nonce)), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_GET_NONCE, &out, sizeof(out)), 0);
    ASSERT_COMPARE("nonce", out.data, out.dataLen, nonce, sizeof(nonce));

    /* 0xff: overwrite with different bytes while preserving the 128-byte length. */
    memset(nonce, 0xff, sizeof(nonce));
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_SET_NONCE, nonce, sizeof(nonce)), 0);
    out = (BSL_Buffer){0}; /* Discard the previously borrowed buffer before reading the replacement. */
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_GET_NONCE, &out, sizeof(out)), 0);
    ASSERT_COMPARE("replaced nonce", out.data, out.dataLen, nonce, sizeof(nonce));

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_NONCE_TC002
 * @brief Reject NULL and out-of-range nonce input.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_NONCE_TC002(void)
{
    HITLS_OCSP_BasicResp *basic = NULL;
    uint8_t nonce[129] = {0}; /* One byte beyond the maximum nonce length. */

    TestMemInit();

    basic = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(basic != NULL);

    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_SET_NONCE, NULL, 0), HITLS_OCSP_ERR_NULL_POINTER);

    /* 32 bytes: otherwise-valid nonce length with a NULL input pointer. */
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_SET_NONCE, NULL, 32), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_SET_NONCE, nonce, 0),
        HITLS_X509_ERR_EXT_OCSP_NONCE_LEN);
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_SET_NONCE, nonce, sizeof(nonce)),
        HITLS_X509_ERR_EXT_OCSP_NONCE_LEN);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_BASIC_RESP_CTRL_TC001
 * @brief Reject incorrect fixed-size controls without changing outputs.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_BASIC_RESP_CTRL_TC001(Hex *der)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_BasicResp *empty = NULL;
    uint32_t count = 0;
    /* 64 bytes: aligned output buffer with spare bytes for oversized-length checks. */
    union { BSL_TIME time; BSL_Buffer buffer; uint8_t bytes[64]; } out = {0}, before = {0};

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    empty = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(empty != NULL);

    memset(&out, 0xa5, sizeof(out)); /* Aligned unchanged-output sentinel. */
    before = out;
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_GET_PRODUCED_AT,
        &out, 0), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_GET_PRODUCED_AT,
        &out, sizeof(BSL_TIME) - 1), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_GET_PRODUCED_AT,
        &out, sizeof(BSL_TIME) + 1), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_COMPARE("unchanged output", &out, sizeof(out), &before, sizeof(before));

    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_GET_NONCE,
        &out, 0), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_GET_NONCE,
        &out, sizeof(BSL_Buffer) - 1), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_GET_NONCE,
        &out, sizeof(BSL_Buffer) + 1), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_COMPARE("unchanged output", &out, sizeof(out), &before, sizeof(before));

    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(empty, HITLS_OCSP_BASICRESP_ADD_RESP,
        &out, 0), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(empty, HITLS_OCSP_BASICRESP_ADD_RESP,
        &out, sizeof(HITLS_OCSP_SingleResp *) - 1), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(empty, HITLS_OCSP_BASICRESP_ADD_RESP,
        &out, sizeof(HITLS_OCSP_SingleResp *) + 1), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespCount(empty, &count), 0);
    ASSERT_EQ(count, 0);

EXIT:
    HITLS_OCSP_BasicRespFree(empty);
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_SIGN_TC001
 * @brief Sign and verify algorithm and responder-ID variants with independent DER checks.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_SIGN_TC001(int alg, int parameter, int md, int prehash, int pss, int flags, Hex *expectedAlg,
    char *keyFile, char *certFile, char *caFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *ca = NULL, *external = NULL;
    HITLS_OCSP_Resp *resp = NULL, *parsed = NULL;
    HITLS_OCSP_BasicResp *borrowed = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_List *certs = NULL;
    BSL_Buffer der = {0}, again = {0}, certDer = {0}, nonceOut = {0};
    uint8_t nonce[32]; /* OCSP nonce contents 00..1f. */
    uint32_t i, count = 0;
    int64_t verifyTime = 1793016000; /* 2026-10-26 12:00:00 UTC. */
    HITLS_X509_SignAlgParam param = {.algId = BSL_CID_RSASSAPSS,
        .rsaPss = {.mdId = CRYPT_MD_SHA256, .mgfId = CRYPT_MD_SHA256, .saltLen = 32}}; /* SHA-256 salt bytes. */

    TestMemInit();

    ASSERT_EQ(TestRandInit(), 0);
    if (alg == CRYPT_PKEY_XMSS || alg == CRYPT_PKEY_XMSSMT) {
        /* Keep stateful signing indexes on one fresh live context. */
        ASSERT_TRUE(NewKey(alg, parameter, prehash, &key));
        ASSERT_TRUE(NewSigner(key, key, md, &cert));
    } else {
        ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, keyFile, NULL, 0, &key), 0);
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, caFile, &ca), 0);
    }
    ASSERT_TRUE(NewBasic(cert, &basic));
    for (i = 0; i < sizeof(nonce); i++) {
        nonce[i] = (uint8_t)i;
    }
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_SET_NONCE, nonce, sizeof(nonce)), 0);
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &certDer), 0);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &certDer, &external), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(certs != NULL && store != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, external, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, ca == NULL ? external : ca, 0), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);

    g_clockMinute = 0;
    STUB_REPLACE(BSL_SAL_SysTimeGet, FixedTime);
    ASSERT_EQ(HITLS_OCSP_BasicRespSign(md, key, pss ? &param : NULL, cert, NULL, basic, flags), 0);
    STUB_RESTORE(BSL_SAL_SysTimeGet);
    HITLS_X509_CertFree(cert);
    cert = NULL; /* The response must retain its own embedded reference. */
    resp = HITLS_OCSP_RespNew(HITLS_OCSP_RESP_STATUS_SUCCESSFUL, basic);
    ASSERT_TRUE(resp != NULL);
    basic = NULL;

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, resp, &der), 0);
    ASSERT_TRUE(CheckResponseDer(der, expectedAlg, external, flags));

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &der, &parsed), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(parsed, HITLS_OCSP_RESP_GET_BASIC, &borrowed, sizeof(borrowed)), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespCount(borrowed, &count), 0);
    ASSERT_EQ(count, 1);

    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(borrowed, HITLS_OCSP_BASICRESP_GET_NONCE, &nonceOut, sizeof(nonceOut)), 0);
    ASSERT_COMPARE("nonce", nonceOut.data, nonceOut.dataLen, nonce, sizeof(nonce));

    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(borrowed, certs, store, 0), 0);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, parsed, &again), 0);
    ASSERT_COMPARE("response DER", der.data, der.dataLen, again.data, again.dataLen);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    STUB_RESTORE(BSL_SAL_SysTimeGet);
    HITLS_OCSP_RespFree(resp);
    HITLS_OCSP_RespFree(parsed);
    HITLS_X509_CertFree(ca);
    HITLS_X509_CertFree(external);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    BSL_SAL_Free(der.data);
    BSL_SAL_Free(again.data);
    BSL_SAL_Free(certDer.data);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_SIGN_TC002
 * @brief Reject invalid response signing state or flags.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_SIGN_TC002(void)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;

    TestMemInit();

    ASSERT_EQ(TestRandInit(), 0);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, KEY_RSA, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_RSA, &cert), 0);

    basic = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(basic != NULL);

    /* Observe the signed/empty state guard. */
    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, basic, 0),
        HITLS_OCSP_ERR_EMPTY_RESPONSE);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_SIGN_TC003
 * @brief Reject invalid response signing state or flags.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_SIGN_TC003(void)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;

    TestMemInit();

    ASSERT_EQ(TestRandInit(), 0);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, KEY_RSA, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_RSA, &cert), 0);
    ASSERT_TRUE(NewBasic(cert, &basic));

    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, basic, 0), 0);

    /* Observe the signed/empty state guard. */
    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, basic, 0),
        HITLS_OCSP_ERR_ALREADY_SIGNED);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_SIGN_TC004
 * @brief Reject invalid response signing state or flags.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_SIGN_TC004(void)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;

    TestMemInit();

    ASSERT_EQ(TestRandInit(), 0);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, KEY_RSA, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_RSA, &cert), 0);
    ASSERT_TRUE(NewBasic(cert, &basic));

    /* Unknown flag bit must be rejected. */
    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, basic, 0x80000000),
        HITLS_OCSP_ERR_INVALID_PARAM);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_SIGN_TC005
 * @brief Reject an RSA private key that does not match the signer certificate.
 * @expect Response signing returns CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_SIGN_TC005(char *otherKeyFile, char *certFile)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, otherKeyFile, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_TRUE(NewBasic(cert, &basic));

    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, basic, 0),
        CRYPT_RSA_KEYPAIRWISE_CONSISTENCY_FAILURE);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_SIGN_TC006
 * @brief Reject a matching SM2 key and signer certificate.
 * @expect ALG_UNSUPPORT from response signing.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_SIGN_TC006(void)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW,
        "../testdata/cert/pem/sm2.ca_v1.key", NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, "../testdata/cert/pem/sm2.ca_v1.crt", &cert), 0);
    ASSERT_TRUE(NewBasic(cert, &basic));

    /* OCSP must reject SM2 signing even when the key matches the certificate. */
    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SM3, key, NULL, cert, NULL, basic, 0), HITLS_X509_ERR_ALG_UNSUPPORT);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_SIGN_TC007
 * @brief Inject failure in BSL_ASN1_EncodeTemplate.
 * @expect The injected error and unsigned response state.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_SIGN_TC007(void)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, KEY_RSA, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_RSA, &cert), 0);

    /* Inject failure and check that no usable signature remains. */
    ASSERT_TRUE(NewBasic(cert, &basic));

    g_injected = false;
    STUB_REPLACE(BSL_ASN1_EncodeTemplate, FailTbs);

    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, basic, 0), BSL_MALLOC_FAIL);
    STUB_RESTORE(BSL_ASN1_EncodeTemplate);
    ASSERT_TRUE(g_injected);

    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(basic, NULL, NULL, 0), HITLS_OCSP_ERR_NOT_SIGNED);

EXIT:
    STUB_RESTORE(BSL_ASN1_EncodeTemplate);
    HITLS_OCSP_BasicRespFree(basic);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_SIGN_TC008
 * @brief Inject failure in CRYPT_EAL_PkeySign.
 * @expect The injected error and unsigned response state.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_SIGN_TC008(void)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, KEY_RSA, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_RSA, &cert), 0);

    /* Inject failure and check that no usable signature remains. */
    ASSERT_TRUE(NewBasic(cert, &basic));

    g_injected = false;
    STUB_REPLACE(CRYPT_EAL_PkeySign, FailSign);

    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, basic, 0), BSL_MALLOC_FAIL);
    STUB_RESTORE(CRYPT_EAL_PkeySign);
    ASSERT_TRUE(g_injected);

    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(basic, NULL, NULL, 0), HITLS_OCSP_ERR_NOT_SIGNED);

EXIT:
    STUB_RESTORE(CRYPT_EAL_PkeySign);
    HITLS_OCSP_BasicRespFree(basic);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_SIGN_TC009
 * @brief Inject failure in BSL_LIST_New.
 * @expect The injected error and unsigned response state.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_SIGN_TC009(void)
{
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_X509_Cert *cert = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, KEY_RSA, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_RSA, &cert), 0);

    /* Inject failure and check that no usable signature remains. */
    ASSERT_TRUE(NewBasic(cert, &basic));

    g_injected = false;
    STUB_REPLACE(BSL_LIST_New, FailList);

    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, basic, 0), BSL_MALLOC_FAIL);
    STUB_RESTORE(BSL_LIST_New);
    ASSERT_TRUE(g_injected);

    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(basic, NULL, NULL, 0), HITLS_OCSP_ERR_NOT_SIGNED);

EXIT:
    STUB_RESTORE(BSL_LIST_New);
    HITLS_OCSP_BasicRespFree(basic);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_CREATE_TC001
 * @brief Reject inconsistent outer status and BasicResp state.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_CREATE_TC001(void)
{
    HITLS_OCSP_Resp *resp = NULL;

    TestMemInit();

    resp = HITLS_OCSP_RespNew(0, NULL);
    ASSERT_TRUE(resp == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_INVALID_PARAM);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_CREATE_TC002
 * @brief Reject inconsistent outer status and BasicResp state.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_CREATE_TC002(void)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;

    TestMemInit();

    basic = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(basic != NULL);

    resp = HITLS_OCSP_RespNew(0, basic);
    ASSERT_TRUE(resp == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_NOT_SIGNED);

EXIT:
    /* Only a failed constructor leaves the BasicResp with the caller. */
    if (resp == NULL) {
        HITLS_OCSP_BasicRespFree(basic);
    }
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_CREATE_TC003
 * @brief Allow error statuses without a BasicResp.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_CREATE_TC003(int expectedStatus)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    int32_t status = 0;

    TestMemInit();

    resp = HITLS_OCSP_RespNew(expectedStatus, NULL);
    ASSERT_TRUE(resp != NULL);

    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_STATUS, &status, sizeof(status)), 0);
    ASSERT_EQ(status, expectedStatus);

    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)),
        HITLS_OCSP_ERR_FIELD_NOT_PRESENT);
    ASSERT_TRUE(basic == NULL);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_CREATE_TC004
 * @brief Reject inconsistent outer status and BasicResp state.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_CREATE_TC004(void)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *cert = NULL;
    CRYPT_EAL_PkeyCtx *key = NULL;

    TestMemInit();

    ASSERT_EQ(TestRandInit(), 0);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, KEY_RSA, NULL, 0, &key), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_RSA, &cert), 0);
    ASSERT_TRUE(NewBasic(cert, &basic));

    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, cert, NULL, basic, 0), 0);

    resp = HITLS_OCSP_RespNew(1, basic);
    ASSERT_TRUE(resp == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_INVALID_PARAM);

EXIT:
    /* Only a failed constructor leaves the BasicResp with the caller. */
    if (resp == NULL) {
        HITLS_OCSP_BasicRespFree(basic);
    }
    HITLS_OCSP_RespFree(resp);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_CREATE_TC005
 * @brief Reject undefined outer response statuses.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_CREATE_TC005(void)
{
    HITLS_OCSP_Resp *resp = NULL;

    TestMemInit();

    /* -1: undefined OCSP response status. */
    resp = HITLS_OCSP_RespNew(-1, NULL);
    ASSERT_TRUE(resp == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_INVALID_PARAM);

    /* 4: undefined OCSP response status. */
    resp = HITLS_OCSP_RespNew(4, NULL);
    ASSERT_TRUE(resp == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_INVALID_PARAM);

    /* 7: undefined OCSP response status. */
    resp = HITLS_OCSP_RespNew(7, NULL);
    ASSERT_TRUE(resp == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_OCSP_ERR_INVALID_PARAM);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_CTRL_TC001
 * @brief Reject incorrect response query arguments.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_CTRL_TC001(Hex *der)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    /* 32 bytes: aligned output buffer with spare bytes for oversized-length checks. */
    union { void *ptr; uint8_t bytes[32]; } out = {0}, before = {0};

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    memset(&out, 0xa5, sizeof(out)); /* Sentinel for failed queries. */
    before = out;
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_STATUS, &out, 0),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_STATUS, &out, sizeof(int32_t) - 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_STATUS, &out, sizeof(int32_t) + 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_STATUS, NULL, sizeof(int32_t)),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_COMPARE("unchanged output", &out, sizeof(out), &before, sizeof(before));

    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &out, 0),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &out, sizeof(HITLS_OCSP_BasicResp *) - 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &out, sizeof(HITLS_OCSP_BasicResp *) + 1),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, NULL, sizeof(HITLS_OCSP_BasicResp *)),
        HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_COMPARE("unchanged output", &out, sizeof(out), &before, sizeof(before));

    /* INT32_MAX is not a supported OCSP response command. */
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, INT32_MAX, &out, sizeof(out)), HITLS_OCSP_ERR_CMD_UNSUPPORT);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_ENCODE_TC001
 * @brief Reject invalid encoder arguments without changing the output.
 * @expect Match the specified result and preserve ownership.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_ENCODE_TC001(void)
{
    HITLS_OCSP_Resp *obj = NULL;
    BSL_Buffer output = {0};
    uint8_t sentinel = 0xa5; /* 0xa5: sentinel byte used to detect output modification. */
    BSL_Buffer occupied = {&sentinel, 1};

    TestMemInit();

    obj = HITLS_OCSP_RespNew(HITLS_OCSP_RESP_STATUS_INTERNAL_ERROR, NULL);
    ASSERT_TRUE(obj != NULL);

    /* Reject invalid arguments and preserve the existing output buffer. */
    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, NULL, &output), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_TRUE(output.data == NULL);
    ASSERT_EQ(output.dataLen, 0);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, obj, NULL), HITLS_OCSP_ERR_NULL_POINTER);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, obj, &occupied), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(occupied.data == &sentinel);
    ASSERT_EQ(occupied.dataLen, 1);
    ASSERT_EQ(sentinel, 0xa5); /* 0xa5: sentinel byte used to detect output modification. */

    /* -1: unsupported encoding format. */
    ASSERT_EQ(HITLS_OCSP_RespGenBuff(-1, obj, &output), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(output.data == NULL);
    ASSERT_EQ(output.dataLen, 0);

EXIT:
    BSL_SAL_Free(output.data);
    HITLS_OCSP_RespFree(obj);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_PARSE_TC001
 * @brief Reject invalid parser arguments without replacing existing output.
 * @expect Match the specified result and preserve ownership.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_PARSE_TC001(void)
{
    HITLS_OCSP_Resp *obj = NULL, *existing = NULL, *saved = NULL;
    uint8_t placeholder = 0;
    BSL_Buffer input = {&placeholder, sizeof(placeholder)}, noData = {NULL, sizeof(placeholder)};

    TestMemInit();

    existing = HITLS_OCSP_RespNew(HITLS_OCSP_RESP_STATUS_INTERNAL_ERROR, NULL);
    ASSERT_TRUE(existing != NULL);
    saved = existing;

    /* Argument checks reject these inputs before decoding the placeholder byte. */
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, NULL, &obj), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_TRUE(obj == NULL);

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &noData, &obj), HITLS_OCSP_ERR_NULL_POINTER);
    ASSERT_TRUE(obj == NULL);

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &input, NULL), HITLS_OCSP_ERR_NULL_POINTER);

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &input, &existing), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(existing == saved);

    /* -1: unsupported encoding format. */
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(-1, &input, &obj), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(obj == NULL);

EXIT:
    HITLS_OCSP_RespFree(obj);
    HITLS_OCSP_RespFree(existing);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_ROUND_TRIP_TC001
 * @brief Check parsed statuses and nonce, then compare re-encoded DER with the input.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_ROUND_TRIP_TC001(Hex *der)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_SingleResp *single = NULL;
    BSL_Buffer encoded = {0}, nonce = {0};
    int32_t status = 0;
    uint32_t count = 0, i;
    uint8_t expected[32]; /* Nonce 00..1f. */

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_STATUS, &status, sizeof(status)), 0);
    ASSERT_EQ(status, HITLS_OCSP_RESP_STATUS_SUCCESSFUL);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetRespCount(basic, &count), 0);
    ASSERT_EQ(count, 3); /* GOOD, REVOKED, UNKNOWN, in that order. */
    for (i = 0; i < count; i++) {
        ASSERT_EQ(HITLS_OCSP_BasicRespGetRespByIndex(basic, i, &single), 0);
        ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_CERT_STATUS, &status, sizeof(status)), 0);
        ASSERT_EQ(status, i);
    }

    for (i = 0; i < sizeof(expected); i++) {
        expected[i] = (uint8_t)i;
    }
    ASSERT_EQ(HITLS_OCSP_BasicRespCtrl(basic, HITLS_OCSP_BASICRESP_GET_NONCE, &nonce, sizeof(nonce)), 0);
    ASSERT_COMPARE("nonce", nonce.data, nonce.dataLen, expected, sizeof(expected));

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, resp, &encoded), 0);
    ASSERT_COMPARE("complete response", encoded.data, encoded.dataLen, der->x, der->len);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_SAL_Free(encoded.data);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_ROUND_TRIP_TC002
 * @brief Round-trip each error status without responseBytes.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_ROUND_TRIP_TC002(int expectedStatus)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_OCSP_Resp *parsed = NULL;
    BSL_Buffer der = {0}, again = {0};
    int32_t status = 0;

    TestMemInit();

    resp = HITLS_OCSP_RespNew(expectedStatus, NULL);
    ASSERT_TRUE(resp != NULL);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, resp, &der), 0);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &der, &parsed), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(parsed, HITLS_OCSP_RESP_GET_STATUS, &status, sizeof(status)), 0);
    ASSERT_EQ(status, expectedStatus);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(parsed, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)),
        HITLS_OCSP_ERR_FIELD_NOT_PRESENT);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, parsed, &again), 0);
    ASSERT_COMPARE("error response DER", der.data, der.dataLen, again.data, again.dataLen);
    HITLS_OCSP_RespFree(NULL);

EXIT:
    BSL_SAL_Free(der.data);
    BSL_SAL_Free(again.data);
    HITLS_OCSP_RespFree(resp);
    HITLS_OCSP_RespFree(parsed);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_PARSE_TC002
 * @brief Reject malformed response DER from each input group.
 * @expect Return the specified error and leave the output NULL.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_PARSE_TC002(Hex *der, int expectedRet, int expectedFirstError)
{
    HITLS_OCSP_Resp *resp = NULL;

    TestMemInit();

    /* Each data group isolates a DER defect and specifies its exact error. */
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), expectedRet);
    ASSERT_TRUE(resp == NULL);
    /* Preserve the former malformed-DER test's first-error observation. */
    ASSERT_EQ(BSL_ERR_GetError(), expectedFirstError);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_ROUND_TRIP_TC003
 * @brief Preserve complete DER for unknown extensions and length boundaries.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_ROUND_TRIP_TC003(Hex *der)
{
    HITLS_OCSP_Resp *resp = NULL;
    BSL_Buffer out = {0};

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, resp, &out), 0);

    /* Data groups cover unknown extensions and canonical short/long DER lengths. */
    ASSERT_COMPARE("response DER", out.data, out.dataLen, der->x, der->len);

EXIT:
    BSL_SAL_Free(out.data);
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_PARSE_TC003
 * @brief Parse file inputs at and beyond the entry limit.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_PARSE_TC003(char *path, int expectedRet, int expectedCount)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    BSL_Buffer der = {0};
    uint32_t count = 0;

    TestMemInit();

    ASSERT_EQ(BSL_SAL_ReadFile(path, &der.data, &der.dataLen), 0);

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &der, &resp), expectedRet);
    if (expectedRet == 0) {
        ASSERT_TRUE(resp != NULL);

        ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);
        ASSERT_EQ(HITLS_OCSP_BasicRespGetRespCount(basic, &count), 0);
        ASSERT_EQ(count, expectedCount);
    } else {
        ASSERT_TRUE(resp == NULL);
    }

EXIT:
    BSL_SAL_Free(der.data);
    HITLS_OCSP_RespFree(resp);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_GET_SIGNER_TC001
 * @brief Preserve caller-owned non-NULL output on rejection.
 * @details certs: matching certificate; embedded: none. Store is not used by this API.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_GET_SIGNER_TC001(Hex *der, char *certFile)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *cert = NULL, *found = NULL;
    HITLS_X509_List *certs = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, cert, BSL_LIST_POS_END), 0);

    found = cert; /* Caller-owned non-NULL output must not be replaced. */
    ASSERT_EQ(HITLS_OCSP_BasicRespGetSigner(basic, certs, &found), HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_TRUE(found == cert);
    found = NULL;

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_CertFree(cert);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_GET_SIGNER_TC002
 * @brief Reject mismatching responder name or key hash.
 * @details certs: one certificate with a different Subject or SHA1 key hash; embedded: none. No store.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_GET_SIGNER_TC002(Hex *der, char *certFile)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *cert = NULL, *found = NULL;
    HITLS_X509_List *certs = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, cert, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetSigner(basic, certs, &found), HITLS_OCSP_ERR_SIGNER_NOT_FOUND);
    ASSERT_TRUE(found == NULL);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(found);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_GET_SIGNER_TC003
 * @brief Match responder name or independent SPKI SHA1 and retain a reference.
 * @details certs: matching algorithm-specific certificate; embedded: none. Store is not used by this API.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_GET_SIGNER_TC003(Hex *der, char *certFile)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *cert = NULL, *found = NULL;
    HITLS_X509_List *certs = NULL;
    BSL_Buffer encoded = {0};

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, cert, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetSigner(basic, certs, &found), 0);
    ASSERT_TRUE(found == cert);
    HITLS_X509_CertFree(cert);
    cert = NULL;
    BSL_LIST_FREE(certs, KeepCert);
    certs = NULL;
    HITLS_OCSP_RespFree(resp);
    resp = NULL;

    /* The returned reference survives the source certificate, list and response. */
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, found, &encoded), 0);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_CertFree(cert);
    BSL_SAL_Free(encoded.data);
    HITLS_X509_CertFree(found);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_GET_SIGNER_TC004
 * @brief Prefer external signer over embedded same-key certificate.
 * @details certs: DA; embedded: DB with the same public key; subjects differ. Store is not used by this API.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_GET_SIGNER_TC004(Hex *der, char *certFile)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *cert = NULL, *found = NULL;
    HITLS_X509_List *certs = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, cert, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetSigner(basic, certs, &found), 0);
    ASSERT_TRUE(found == cert);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(found);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_GET_SIGNER_TC005
 * @brief Return the first matching external certificate.
 * @details certs: [DA, DB], then [DB, DA]; embedded: none. Store is not used by this API.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_GET_SIGNER_TC005(Hex *der, char *certFile, char *otherFile)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *cert = NULL, *found = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_X509_Cert *other = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, otherFile, &other), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, cert, BSL_LIST_POS_END), 0);
    ASSERT_EQ(BSL_LIST_AddElement(certs, other, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetSigner(basic, certs, &found), 0);
    ASSERT_TRUE(found == cert);
    HITLS_X509_CertFree(found);
    found = NULL;
    BSL_LIST_FREE(certs, KeepCert);

    // When multiple certificates with the same public key match,
    // the order of exchange candidates will alter the returned signer certificate
    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, other, BSL_LIST_POS_END), 0);
    ASSERT_EQ(BSL_LIST_AddElement(certs, cert, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_OCSP_BasicRespGetSigner(basic, certs, &found), 0);
    ASSERT_TRUE(found == other);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_CertFree(cert);
    HITLS_X509_CertFree(other);
    HITLS_X509_CertFree(found);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_VERIFY_TC001
 * @brief Verify signature and issuer authorization with one trusted root.
 * @details certs: one candidate from candidateFile, matching signer or unrelated root.
 * Store: rootFile trusted. Embedded: signer and issuer chain.
 * Each data group specifies flags and the expected signature or authorization result.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_VERIFY_TC001(Hex *der, char *candidateFile, char *rootFile, int flags, int expectedRet)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *candidate = NULL, *root = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    int64_t verifyTime = 1793016000; /* 2026-10-26 12:00:00 UTC. */

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, candidateFile, &candidate), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, rootFile, &root), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(certs != NULL && store != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);
    ASSERT_EQ(BSL_LIST_AddElement(certs, candidate, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, 0), 0);

    /* Verify signature, then apply the configured source and authorization policy. */
    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(basic, certs, store, flags), expectedRet);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(candidate);
    HITLS_X509_CertFree(root);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_VERIFY_TC002
 * @brief Reject NULL response, unsupported flags and unsigned state.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_VERIFY_TC002(void)
{
    HITLS_OCSP_BasicResp *basic = NULL;

    TestMemInit();

    basic = HITLS_OCSP_BasicRespNew();
    ASSERT_TRUE(basic != NULL);

    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(NULL, NULL, NULL, 0), HITLS_OCSP_ERR_NULL_POINTER);

    /* Bit 31 is unsupported; flags are checked before the unsigned state. */
    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(basic, NULL, NULL, 1U << 31), HITLS_OCSP_ERR_INVALID_PARAM);

    /* Unsigned state is rejected before candidate and store lookup. */
    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(basic, NULL, NULL, 0), HITLS_OCSP_ERR_NOT_SIGNED);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_VERIFY_TC003
 * @brief Check signer source and issuer authorization.
 * @details certs: unrelated RSA root, no matching signer.
 * Store: matching root.
 * Embedded: signer and its issuer chain.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_VERIFY_TC003(Hex *der, char *rootFile)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *root = NULL, *distractor = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    BSL_Buffer encoded = {0};
    int64_t verifyTime = 1793016000; /* 2026-10-26 12:00:00 UTC. */

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, rootFile, &root), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(certs != NULL && store != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_RSA, &distractor), 0);
    ASSERT_EQ(BSL_LIST_AddElement(certs, distractor, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, 0), 0);

    /* Preserve the external signatureAlgorithm, including absent HSS parameters. */
    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, resp, &encoded), 0);
    ASSERT_COMPARE("signed response", encoded.data, encoded.dataLen, der->x, der->len);

    /* Verify signature, then apply the configured source and authorization policy. */
    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(basic, certs, store, 0), 0);

EXIT:
    BSL_SAL_Free(encoded.data);
    HITLS_OCSP_RespFree(resp);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(distractor);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_VERIFY_TC004
 * @brief Verify TRUSTOTHER and signer-source behavior without a store.
 * @details certs: one candidate from candidateFile, matching signer or unrelated root.
 * Store: NULL; no trust store is constructed.
 * Embedded certificates and expected authorization outcome are specified per data group.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_VERIFY_TC004(Hex *der, char *candidateFile, int flags, int expectedRet)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *candidate = NULL;
    HITLS_X509_List *certs = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, candidateFile, &candidate), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(certs, candidate, BSL_LIST_POS_END), 0);

    /* Verify signature, then apply the configured source and authorization policy. */
    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(basic, certs, NULL, flags), expectedRet);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_CertFree(candidate);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_VERIFY_TC005
 * @brief Check signer source and issuer authorization.
 * @details certs: signer, issuer and untrusted root.
 * Store: empty.
 * Embedded: signer and its issuer chain.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_VERIFY_TC005(Hex *der, char *signerFile, char *rootFile)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *signer = NULL, *root = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    int64_t verifyTime = 1793016000; /* 2026-10-26 12:00:00 UTC. */
    HITLS_X509_Cert *issuer = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, signerFile, &signer), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, rootFile, &root), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(certs != NULL && store != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);
    ASSERT_EQ(BSL_LIST_AddElement(certs, signer, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/ocsp/c14-h1-interca-by-h0.cert.pem", &issuer), 0);
    ASSERT_EQ(BSL_LIST_AddElement(certs, issuer, BSL_LIST_POS_END), 0);
    ASSERT_EQ(BSL_LIST_AddElement(certs, root, BSL_LIST_POS_END), 0);

    /* Verify signature, then apply the configured source and authorization policy. */
    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(basic, certs, store, 0),
        HITLS_X509_ERR_VFY_SELF_SIGNED_CERT_IN_CHAIN);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(signer);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(issuer);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_PKI_OCSP_RESP_VERIFY_TC006
 * @brief Verify mixed-issuer responses with two trusted roots.
 * @details certs: one candidate from candidateFile, matching signer or unrelated root.
 * Store: rootFile and independent root B trusted.
 * Embedded certificates and expected authorization outcome are specified per data group.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_VERIFY_TC006(Hex *der, char *candidateFile, char *rootFile, int flags, int expectedRet)
{
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_Cert *candidate = NULL, *root = NULL;
    HITLS_X509_List *certs = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    int64_t verifyTime = 1793016000; /* 2026-10-26 12:00:00 UTC. */
    HITLS_X509_Cert *otherRoot = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, (BSL_Buffer *)der, &resp), 0);
    ASSERT_EQ(HITLS_OCSP_RespCtrl(resp, HITLS_OCSP_RESP_GET_BASIC, &basic, sizeof(basic)), 0);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, candidateFile, &candidate), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, rootFile, &root), 0);

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(certs != NULL && store != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), 0);
    ASSERT_EQ(BSL_LIST_AddElement(certs, candidate, BSL_LIST_POS_END), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, root, 0), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM,
        "../testdata/cert/ocsp/c15-h0-rootca.cert.pem", &otherRoot), 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, otherRoot, 0), 0);

    /* Verify signature, then apply the configured source and authorization policy. */
    ASSERT_EQ(HITLS_OCSP_BasicRespVerify(basic, certs, store, flags), expectedRet);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_LIST_FREE(certs, KeepCert);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(candidate);
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(otherRoot);
    BSL_ERR_ClearError();
}
/* END_CASE */

/* ---------------------------------------------------------------------------
 * Hand-built DER fixtures for the parse limits that have no writer path.
 * ------------------------------------------------------------------------- */

/* SingleResponse: GOOD, 2026-01-01 00:00:00Z, 79 bytes. */
static const uint8_t g_ocspTestSingleRespDer[] = {
    0x30, 0x4F,
    0x30, 0x3A,
        0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00,
        0x04, 0x14, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        0x04, 0x14, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
        0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
        0x02, 0x01, 0x01,
    0x80, 0x00,
    0x18, 0x0F, 0x32, 0x30, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A,
};

/* byKey ResponderID used by the generic response builder. */
static const uint8_t g_ocspTestResponderIdByKey[] = {
    0xA2, 0x16, 0x04, 0x14, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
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

/* RDNSequence SEQUENCE TLV with |rdnCount| uniform 11-byte RDNs. */
static uint8_t *OcspBuildNameDer(uint32_t rdnCount, uint32_t *outLen)
{
    if (rdnCount == 0 || rdnCount > UINT32_MAX / sizeof(g_ocspTestRdnDer)) {
        return NULL;
    }
    uint32_t contentLen = rdnCount * sizeof(g_ocspTestRdnDer);
    uint8_t *content = BSL_SAL_Malloc(contentLen);
    if (content == NULL) {
        return NULL;
    }
    for (uint32_t i = 0; i < rdnCount; i++) {
        memcpy(content + i * sizeof(g_ocspTestRdnDer), g_ocspTestRdnDer, sizeof(g_ocspTestRdnDer));
    }
    uint8_t *out = OcspWrapTlv(0x30, content, contentLen, outLen);
    BSL_SAL_Free(content);
    return out;
}

/* Successful OCSPResponse carrying |respCount| SingleResponses and |extCount|
 * response-level extensions; |certsContent| fills the optional certs [0]. */
static uint8_t *OcspBuildRespDerEx(const uint8_t *responderId, uint32_t responderIdLen,
                                   const uint8_t *certsContent, uint32_t certsContentLen,
                                   const uint8_t *singleDer, uint32_t singleDerLen,
                                   uint32_t respCount, uint32_t extCount, uint32_t *outLen)
{
    static const uint8_t producedAt[] = {
        0x18, 0x0F, 0x32, 0x30, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A,
    };
    static const uint8_t sigAlg[] = {
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
    };
    static const uint8_t signature[] = {0x03, 0x02, 0x00, 0xFF};
    static const uint8_t basicOid[] = {
        0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
    };
    static const uint8_t respStatus[] = {0x0A, 0x01, 0x00};

    uint8_t *listContent = NULL;
    uint8_t *extSeq = NULL;
    uint8_t *extExplicit = NULL;
    uint8_t *certsSeq = NULL;
    uint8_t *certsExplicit = NULL;
    uint8_t *respSeq = NULL;
    uint8_t *rdContent = NULL;
    uint8_t *rd = NULL;
    uint8_t *basicContent = NULL;
    uint8_t *basic = NULL;
    uint8_t *octets = NULL;
    uint8_t *rbContent = NULL;
    uint8_t *rb = NULL;
    uint8_t *rbExplicit = NULL;
    uint8_t *outerContent = NULL;
    uint8_t *out = NULL;
    uint32_t respSeqLen = 0;
    uint32_t extSeqLen = 0;
    uint32_t extExplicitLen = 0;
    uint32_t certsSeqLen = 0;
    uint32_t certsExplicitLen = 0;
    uint32_t rdContentLen = 0;
    uint32_t rdLen = 0;
    uint32_t basicContentLen = 0;
    uint32_t basicLen = 0;
    uint32_t octetsLen = 0;
    uint32_t rbContentLen = 0;
    uint32_t rbLen = 0;
    uint32_t rbExplicitLen = 0;
    uint32_t outerContentLen = 0;

    if (respCount == 0 || responderId == NULL || responderIdLen == 0 ||
        singleDer == NULL || singleDerLen == 0 ||
        respCount > UINT32_MAX / singleDerLen) {
        return NULL;
    }

    uint32_t listContentLen = respCount * singleDerLen;
    listContent = BSL_SAL_Malloc(listContentLen);
    if (listContent == NULL) {
        goto ERR;
    }
    for (uint32_t i = 0; i < respCount; i++) {
        memcpy(listContent + i * singleDerLen, singleDer, singleDerLen);
    }
    respSeq = OcspWrapTlv(0x30, listContent, listContentLen, &respSeqLen);
    if (respSeq == NULL) {
        goto ERR;
    }

    if (extCount != 0) {
        extSeq = OcspBuildExtSeq(extCount, &extSeqLen);
        if (extSeq == NULL) {
            goto ERR;
        }
        extExplicit = OcspWrapTlv(0xA1, extSeq, extSeqLen, &extExplicitLen);
        if (extExplicit == NULL) {
            goto ERR;
        }
    }

    {
        const uint8_t *parts[4] = {responderId, producedAt, respSeq, extExplicit};
        uint32_t lens[4] = {responderIdLen, sizeof(producedAt), respSeqLen, extExplicitLen};
        rdContent = OcspConcat(parts, lens, extCount != 0 ? 4 : 3, &rdContentLen);
    }
    rd = OcspWrapTlv(0x30, rdContent, rdContentLen, &rdLen);
    if (rd == NULL) {
        goto ERR;
    }
    if (certsContent != NULL && certsContentLen != 0) {
        certsSeq = OcspWrapTlv(0x30, certsContent, certsContentLen, &certsSeqLen);
        if (certsSeq == NULL) {
            goto ERR;
        }
        certsExplicit = OcspWrapTlv(0xA0, certsSeq, certsSeqLen, &certsExplicitLen);
        if (certsExplicit == NULL) {
            goto ERR;
        }
    }
    {
        const uint8_t *parts[4] = {rd, sigAlg, signature, certsExplicit};
        uint32_t lens[4] = {rdLen, sizeof(sigAlg), sizeof(signature), certsExplicitLen};
        basicContent = OcspConcat(parts, lens, certsExplicit != NULL ? 4 : 3, &basicContentLen);
    }
    basic = OcspWrapTlv(0x30, basicContent, basicContentLen, &basicLen);
    octets = OcspWrapTlv(0x04, basic, basicLen, &octetsLen);
    if (octets == NULL) {
        goto ERR;
    }
    {
        const uint8_t *parts[2] = {basicOid, octets};
        uint32_t lens[2] = {sizeof(basicOid), octetsLen};
        rbContent = OcspConcat(parts, lens, 2, &rbContentLen);
    }
    rb = OcspWrapTlv(0x30, rbContent, rbContentLen, &rbLen);
    if (rb == NULL) {
        goto ERR;
    }
    rbExplicit = OcspWrapTlv(0xA0, rb, rbLen, &rbExplicitLen);
    if (rbExplicit == NULL) {
        goto ERR;
    }
    {
        const uint8_t *parts[2] = {respStatus, rbExplicit};
        uint32_t lens[2] = {sizeof(respStatus), rbExplicitLen};
        outerContent = OcspConcat(parts, lens, 2, &outerContentLen);
    }
    if (outerContent != NULL) {
        out = OcspWrapTlv(0x30, outerContent, outerContentLen, outLen);
    }

ERR:
    BSL_SAL_Free(listContent);
    BSL_SAL_Free(extSeq);
    BSL_SAL_Free(extExplicit);
    BSL_SAL_Free(certsSeq);
    BSL_SAL_Free(certsExplicit);
    BSL_SAL_Free(respSeq);
    BSL_SAL_Free(rdContent);
    BSL_SAL_Free(rd);
    BSL_SAL_Free(basicContent);
    BSL_SAL_Free(basic);
    BSL_SAL_Free(octets);
    BSL_SAL_Free(rbContent);
    BSL_SAL_Free(rb);
    BSL_SAL_Free(rbExplicit);
    BSL_SAL_Free(outerContent);
    return out;
}

/* Default response: byKey responderID and no certs. */
static uint8_t *OcspBuildRespDer(uint32_t respCount, uint32_t extCount, uint32_t *outLen)
{
    return OcspBuildRespDerEx(g_ocspTestResponderIdByKey, sizeof(g_ocspTestResponderIdByKey),
                              NULL, 0, g_ocspTestSingleRespDer, sizeof(g_ocspTestSingleRespDer),
                              respCount, extCount, outLen);
}

/* Response whose responderID is byName with |rdnCount| RDNs. */
static uint8_t *OcspBuildRespDerWithName(uint32_t rdnCount, uint32_t *outLen)
{
    uint32_t nameLen = 0;
    uint8_t *name = OcspBuildNameDer(rdnCount, &nameLen);
    if (name == NULL) {
        return NULL;
    }
    uint32_t ridLen = 0;
    uint8_t *rid = OcspWrapTlv(0xA1, name, nameLen, &ridLen);
    BSL_SAL_Free(name);
    if (rid == NULL) {
        return NULL;
    }
    uint8_t *out = OcspBuildRespDerEx(rid, ridLen, NULL, 0, g_ocspTestSingleRespDer,
                                      sizeof(g_ocspTestSingleRespDer), 1, 0, outLen);
    BSL_SAL_Free(rid);
    return out;
}

/* Response carrying |certCount| copies of a real certificate in certs [0]. */
static uint8_t *OcspBuildRespDerWithCerts(uint32_t certCount, uint32_t *outLen)
{
    HITLS_X509_Cert *cert = NULL;
    BSL_Buffer certDer = {0};
    uint8_t *certs = NULL;
    uint8_t *out = NULL;

    if (certCount == 0) {
        return NULL;
    }
    if (HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_RSA, &cert) != 0 ||
        HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &certDer) != 0 ||
        certDer.dataLen == 0 || certCount > UINT32_MAX / certDer.dataLen) {
        goto EXIT;
    }
    uint32_t certsLen = certCount * certDer.dataLen;
    certs = BSL_SAL_Malloc(certsLen);
    if (certs == NULL) {
        goto EXIT;
    }
    for (uint32_t i = 0; i < certCount; i++) {
        memcpy(certs + i * certDer.dataLen, certDer.data, certDer.dataLen);
    }
    out = OcspBuildRespDerEx(g_ocspTestResponderIdByKey, sizeof(g_ocspTestResponderIdByKey),
                             certs, certsLen, g_ocspTestSingleRespDer,
                             sizeof(g_ocspTestSingleRespDer), 1, 0, outLen);
EXIT:
    BSL_SAL_Free(certs);
    BSL_SAL_Free(certDer.data);
    HITLS_X509_CertFree(cert);
    return out;
}

/* Response whose SingleResponse carries |extCount| singleExtensions [1]. */
static uint8_t *OcspBuildRespDerWithSingleExt(uint32_t extCount, uint32_t *outLen)
{
    if (extCount == 0) {
        return NULL;
    }
    uint32_t extLen = 0;
    uint32_t extExplicitLen = 0;
    uint32_t contentLen = 0;
    uint32_t singleLen = 0;
    uint8_t *extSeq = OcspBuildExtSeq(extCount, &extLen);
    if (extSeq == NULL) {
        return NULL;
    }
    uint8_t *extExplicit = OcspWrapTlv(0xA1, extSeq, extLen, &extExplicitLen);
    BSL_SAL_Free(extSeq);
    if (extExplicit == NULL) {
        return NULL;
    }
    /* Reuse the CertID/status/thisUpdate content of the fixed SingleResponse. */
    const uint8_t *parts[2] = {g_ocspTestSingleRespDer + 2, extExplicit};
    uint32_t lens[2] = {sizeof(g_ocspTestSingleRespDer) - 2, extExplicitLen};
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
    uint8_t *out = OcspBuildRespDerEx(g_ocspTestResponderIdByKey, sizeof(g_ocspTestResponderIdByKey),
                                      NULL, 0, single, singleLen, 1, 0, outLen);
    BSL_SAL_Free(single);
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

/**
 * @test  SDV_PKI_OCSP_RESP_EXT_LIMIT_TC001
 * @brief Check the response-level extension count while parsing.
 * @expect The at-limit response parses; one extension more returns
 *         HITLS_X509_ERR_EXT_COUNT_EXCEEDED.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_EXT_LIMIT_TC001(void)
{
    HITLS_OCSP_Resp *resp = NULL;
    BSL_Buffer der = {0};

    TestMemInit();

    der.data = OcspBuildRespDer(1, HITLS_OCSP_MAX_EXT_COUNT, &der.dataLen);
    ASSERT_TRUE(der.data != NULL);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &der, &resp), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(resp != NULL);
    HITLS_OCSP_RespFree(resp);
    resp = NULL;
    BSL_SAL_Free(der.data);
    der.data = NULL;

    der.data = OcspBuildRespDer(1, HITLS_OCSP_MAX_EXT_COUNT + 1, &der.dataLen);
    ASSERT_TRUE(der.data != NULL);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &der, &resp), HITLS_X509_ERR_EXT_COUNT_EXCEEDED);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_X509_ERR_EXT_COUNT_EXCEEDED);
    ASSERT_TRUE(resp == NULL);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_SAL_Free(der.data);
}
/* END_CASE */

/**
 * @test  SDV_PKI_OCSP_RESP_NAME_LIMIT_TC001
 * @brief Check the responderID byName length before name parsing.
 * @expect The Name TLV at the limit parses; one byte more returns NAME_LEN_EXCEEDED.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_NAME_LIMIT_TC001(void)
{
    HITLS_OCSP_Resp *resp = NULL;
    BSL_Buffer der = {0};

    TestMemInit();

    /* 372 eleven-byte RDNs make the Name SEQUENCE TLV exactly 4096 bytes. */
    der.data = OcspBuildRespDerWithName(372, &der.dataLen);
    ASSERT_TRUE(der.data != NULL);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &der, &resp), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(resp != NULL);
    HITLS_OCSP_RespFree(resp);
    resp = NULL;
    BSL_SAL_Free(der.data);
    der.data = NULL;

    der.data = OcspBuildRespDerWithName(373, &der.dataLen);
    ASSERT_TRUE(der.data != NULL);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &der, &resp), HITLS_OCSP_ERR_NAME_LEN_EXCEEDED);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_OCSP_ERR_NAME_LEN_EXCEEDED);
    ASSERT_TRUE(resp == NULL);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_SAL_Free(der.data);
}
/* END_CASE */

/**
 * @test  SDV_PKI_OCSP_RESP_CERTS_LIMIT_TC001
 * @brief Check the certs field count while parsing.
 * @expect The at-limit response parses; one certificate more returns CERT_COUNT_EXCEEDED.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_CERTS_LIMIT_TC001(void)
{
    HITLS_OCSP_Resp *resp = NULL;
    BSL_Buffer der = {0};

    TestMemInit();

    der.data = OcspBuildRespDerWithCerts(HITLS_OCSP_MAX_CERTS, &der.dataLen);
    ASSERT_TRUE(der.data != NULL);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &der, &resp), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(resp != NULL);
    HITLS_OCSP_RespFree(resp);
    resp = NULL;
    BSL_SAL_Free(der.data);
    der.data = NULL;

    der.data = OcspBuildRespDerWithCerts(HITLS_OCSP_MAX_CERTS + 1, &der.dataLen);
    ASSERT_TRUE(der.data != NULL);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &der, &resp), HITLS_OCSP_ERR_CERT_COUNT_EXCEEDED);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_OCSP_ERR_CERT_COUNT_EXCEEDED);
    ASSERT_TRUE(resp == NULL);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_SAL_Free(der.data);
}
/* END_CASE */

/**
 * @test  SDV_PKI_OCSP_RESP_SINGLEEXT_LIMIT_TC001
 * @brief Check the singleExtensions count while parsing.
 * @expect The at-limit response parses; one extension more returns
 *         HITLS_X509_ERR_EXT_COUNT_EXCEEDED.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_SINGLEEXT_LIMIT_TC001(void)
{
    HITLS_OCSP_Resp *resp = NULL;
    BSL_Buffer der = {0};

    TestMemInit();

    der.data = OcspBuildRespDerWithSingleExt(HITLS_OCSP_MAX_EXT_COUNT, &der.dataLen);
    ASSERT_TRUE(der.data != NULL);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &der, &resp), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(resp != NULL);
    HITLS_OCSP_RespFree(resp);
    resp = NULL;
    BSL_SAL_Free(der.data);
    der.data = NULL;

    der.data = OcspBuildRespDerWithSingleExt(HITLS_OCSP_MAX_EXT_COUNT + 1, &der.dataLen);
    ASSERT_TRUE(der.data != NULL);
    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &der, &resp), HITLS_X509_ERR_EXT_COUNT_EXCEEDED);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_X509_ERR_EXT_COUNT_EXCEEDED);
    ASSERT_TRUE(resp == NULL);

EXIT:
    HITLS_OCSP_RespFree(resp);
    BSL_SAL_Free(der.data);
}
/* END_CASE */

/**
 * @test  SDV_PKI_OCSP_RESP_SIGN_NAME_LIMIT_TC001
 * @brief Reject an over-long responderID byName when signing a response.
 * @expect Signing fails with NAME_LEN_EXCEEDED, mirroring the parse limit.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_SIGN_NAME_LIMIT_TC001(void)
{
    HITLS_X509_Cert *target = NULL;
    HITLS_X509_Cert *signer = NULL;
    HITLS_OCSP_BasicResp *basic = NULL;
    CRYPT_EAL_PkeyCtx *key = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_RSA, &target), 0);
    ASSERT_TRUE(NewBasic(target, &basic));
    ASSERT_TRUE(NewKey(CRYPT_PKEY_RSA, 0, 0, &key));
    ASSERT_TRUE(NewLongDnCert(&signer, key, 4200));

    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, signer, NULL, basic, 0),
              HITLS_OCSP_ERR_NAME_LEN_EXCEEDED);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_OCSP_ERR_NAME_LEN_EXCEEDED);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    HITLS_X509_CertFree(target);
    HITLS_X509_CertFree(signer);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test  SDV_PKI_OCSP_RESP_SIGN_CERTS_LIMIT_TC001
 * @brief Reject a certs list over the limit without freezing the response.
 * @expect The over-limit signing attempt returns CERT_COUNT_EXCEEDED before any reference is
 *         taken, so signing the same response again without extra certs succeeds.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_SIGN_CERTS_LIMIT_TC001(void)
{
    HITLS_X509_Cert *target = NULL;
    HITLS_X509_Cert *signer = NULL;
    HITLS_X509_Cert *extra[HITLS_OCSP_MAX_CERTS] = {0};
    HITLS_OCSP_BasicResp *basic = NULL;
    HITLS_X509_List *certs = NULL;
    CRYPT_EAL_PkeyCtx *key = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), 0);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, CERT_RSA, &target), 0);
    ASSERT_TRUE(NewBasic(target, &basic));
    ASSERT_TRUE(NewKey(CRYPT_PKEY_RSA, 0, 0, &key));
    ASSERT_TRUE(NewSigner(key, key, CRYPT_MD_SHA256, &signer));

    certs = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(certs != NULL);
    for (uint32_t i = 0; i < HITLS_OCSP_MAX_CERTS; i++) {
        ASSERT_TRUE(NewSigner(key, key, CRYPT_MD_SHA256, &extra[i]));
        ASSERT_EQ(BSL_LIST_AddElement(certs, extra[i], BSL_LIST_POS_END), BSL_SUCCESS);
    }
    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, signer, certs, basic, 0),
              HITLS_OCSP_ERR_CERT_COUNT_EXCEEDED);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_OCSP_ERR_CERT_COUNT_EXCEEDED);
    ASSERT_EQ(HITLS_OCSP_BasicRespSign(CRYPT_MD_SHA256, key, NULL, signer, NULL, basic, 0), HITLS_PKI_SUCCESS);

EXIT:
    HITLS_OCSP_BasicRespFree(basic);
    HITLS_X509_CertFree(target);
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

/**
 * @test  SDV_PKI_OCSP_RESP_REVOCATION_TIME_TC001
 * @brief Reject a revocationTime the encoder cannot represent.
 * @expect Out-of-range month, a pre-1970 year and a year above 9999 return
 *         INVALID_PARAM; 9999-12-31 23:59:59 is accepted and returned unchanged
 *         by the getter.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_REVOCATION_TIME_TC001(void)
{
    BSL_TIME bad = {0};
    BSL_TIME good = {0};
    BSL_TIME readBack = {0};
    HITLS_OCSP_SingleResp *single = NULL;

    TestMemInit();
    ASSERT_EQ(NewSingle(HITLS_OCSP_CERT_STATUS_REVOKED, &single), 0);

    ASSERT_EQ(BSL_SAL_SysTimeGet(&bad), BSL_SUCCESS);
    bad.month = 13; /* 13: out of the [1, 12] range. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &bad, sizeof(bad)),
              HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_OCSP_ERR_INVALID_PARAM);

    bad.month = 1;
    bad.year = 1969; /* 1969: before the supported epoch. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &bad, sizeof(bad)),
              HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_OCSP_ERR_INVALID_PARAM);

    bad.year = 10000; /* 10000: beyond the four-digit year of GeneralizedTime. */
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &bad, sizeof(bad)),
              HITLS_OCSP_ERR_INVALID_PARAM);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_OCSP_ERR_INVALID_PARAM);

    good.year = 9999; /* 9999: last year the encoder can represent. */
    good.month = 12;
    good.day = 31;
    good.hour = 23;
    good.minute = 59;
    good.second = 59;
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_SET_REVOCATION_TIME, &good, sizeof(good)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_OCSP_SingleRespCtrl(single, HITLS_OCSP_SINGLERESP_GET_REVOCATION_TIME, &readBack,
                                        sizeof(readBack)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(readBack.year, good.year);
    ASSERT_EQ(readBack.month, good.month);
    ASSERT_EQ(readBack.day, good.day);
    ASSERT_EQ(readBack.hour, good.hour);
    ASSERT_EQ(readBack.minute, good.minute);
    ASSERT_EQ(readBack.second, good.second);

EXIT:
    HITLS_OCSP_SingleRespFree(single);
    BSL_ERR_ClearError();
}
/* END_CASE */

/* BasicOCSPResponse whose signature is the empty BIT STRING 03 01 00. That is
 * valid DER (X.690 8.6.2.3) but can never be a usable signature. The TBS is an
 * empty SEQUENCE: parsing fails on the signature before any content is decoded. */
static const uint8_t g_ocspEmptySigRespDer[] = {
    0x30, 0x2A,                                     /* OCSPResponse */
        0x0A, 0x01, 0x00,                           /* responseStatus: successful */
        0xA0, 0x25,                                 /* responseBytes [0] */
            0x30, 0x23,                             /* ResponseBytes */
                0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
                0x04, 0x16,                         /* response OCTET STRING */
                    0x30, 0x14,                     /* BasicOCSPResponse */
                        0x30, 0x00,                 /* tbsResponseData (empty) */
                        0x30, 0x0D,                 /* signatureAlgorithm */
                            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
                            0x05, 0x00,             /* NULL parameters */
                        0x03, 0x01, 0x00,           /* signature: empty BIT STRING */
};

/* Signed OCSPRequest whose signature is the same empty BIT STRING. The CertID is
 * a syntactically valid SHA-1 entry, so parsing reaches the signature. */
static const uint8_t g_ocspEmptySigReqDer[] = {
    0x30, 0x58,                                     /* OCSPRequest */
        0x30, 0x40,                                 /* tbsRequest */
            0x30, 0x3E,                             /* requestList */
                0x30, 0x3C,                         /* Request */
                    0x30, 0x3A,                     /* reqCert (CertID) */
                        0x30, 0x09,                 /* hashAlgorithm */
                            0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A,  /* SHA-1 */
                            0x05, 0x00,
                        0x04, 0x14,                 /* issuerNameHash */
                            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                            0x11, 0x11, 0x11, 0x11,
                        0x04, 0x14,                 /* issuerKeyHash */
                            0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
                            0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
                            0x22, 0x22, 0x22, 0x22,
                        0x02, 0x01, 0x01,           /* serialNumber = 1 */
        0xA0, 0x14,                                 /* optionalSignature [0] */
            0x30, 0x12,                             /* Signature */
                0x30, 0x0D,                         /* signatureAlgorithm */
                    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
                    0x05, 0x00,
                0x03, 0x01, 0x00,                   /* signature: empty BIT STRING */
};

/**
 * @test  SDV_PKI_OCSP_RESP_EMPTY_SIGNATURE_TC001
 * @brief Report an empty signature BIT STRING as an invalid message.
 * @expect The response returns INVALID_RESPONSE and the request INVALID_REQUEST,
 *         not a bogus allocation failure.
 */
/* BEGIN_CASE */
void SDV_PKI_OCSP_RESP_EMPTY_SIGNATURE_TC001(void)
{
    BSL_Buffer respDer = {(uint8_t *)g_ocspEmptySigRespDer, sizeof(g_ocspEmptySigRespDer)};
    BSL_Buffer reqDer = {(uint8_t *)g_ocspEmptySigReqDer, sizeof(g_ocspEmptySigReqDer)};
    HITLS_OCSP_Resp *resp = NULL;
    HITLS_OCSP_Req *req = NULL;

    TestMemInit();

    ASSERT_EQ(HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &respDer, &resp), HITLS_OCSP_ERR_INVALID_RESPONSE);
    ASSERT_TRUE(resp == NULL);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_OCSP_ERR_INVALID_RESPONSE);

    ASSERT_EQ(HITLS_OCSP_ReqParseBuff(BSL_FORMAT_ASN1, &reqDer, &req), HITLS_OCSP_ERR_INVALID_REQUEST);
    ASSERT_TRUE(req == NULL);
    ASSERT_EQ(BSL_ERR_GetError(), HITLS_OCSP_ERR_INVALID_REQUEST);

EXIT:
    HITLS_OCSP_RespFree(resp);
    HITLS_OCSP_ReqFree(req);
    BSL_ERR_ClearError();
}
/* END_CASE */
