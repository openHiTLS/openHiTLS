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

#include "hitls_build.h"
#include "bsl_errno.h"
#include "bsl_asn1.h"
#include "bsl_sal.h"
#include "bsl_list.h"
#include "bsl_params.h"
#include "bsl_obj.h"
#include "crypt_eal_pkey.h"
#include "crypt_params_key.h"
#include "crypt_errno.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_x509.h"
#include "hitls_pki_utils.h"
#include "stub_utils.h"
#include "test.h"

STUB_DEFINE_RET6(int32_t, CRYPT_EAL_PkeySign, const CRYPT_EAL_PkeyCtx *, CRYPT_MD_AlgId,
    const uint8_t *, uint32_t, uint8_t *, uint32_t *);
STUB_DEFINE_RET1(BslList *, BSL_LIST_New, int32_t);

static bool g_injected;

/* Inline shared helpers to avoid unused-function warnings in smaller suites. */
static inline bool NewKey(int alg, int parameter, int prehash, CRYPT_EAL_PkeyCtx **key)
{
    uint8_t exponent[] = {1, 0, 1}; /* 01 00 01: RSA public exponent 65537 in big-endian form. */
    /* 2048: RSA modulus size in bits. */
    CRYPT_EAL_PkeyPara rsa = {.id = CRYPT_PKEY_RSA, .para.rsaPara = {exponent, sizeof(exponent), 2048}};
    bool success = false;

    *key = CRYPT_EAL_PkeyNewCtx(alg);
    ASSERT_TRUE(*key != NULL);
    if (alg == CRYPT_PKEY_RSA) {
        ASSERT_EQ(CRYPT_EAL_PkeySetPara(*key, &rsa), 0);
    } else if (parameter != 0) {
        ASSERT_EQ(CRYPT_EAL_PkeySetParaById(*key, parameter), 0);
    }
    if (alg == CRYPT_PKEY_SLH_DSA && prehash == 0) {
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(*key, CRYPT_CTRL_SET_PREHASH_MODE, &prehash, sizeof(prehash)), 0);
    }
    ASSERT_EQ(CRYPT_EAL_PkeyGen(*key), 0);
    success = true;
EXIT:
    return success;
}

/* A fresh key is never reloaded; stateful signing indexes advance on this live context. */
static inline bool NewSigner(CRYPT_EAL_PkeyCtx *key, CRYPT_EAL_PkeyCtx *subjectKey, int md, HITLS_X509_Cert **cert)
{
    BslList *dn = NULL;
    /* 2026-01-01 00:00:00 UTC: signer certificate validity start. */
    BSL_TIME before = {.year = 2026, .month = 1, .day = 1};
    /* 2040-01-01 00:00:00 UTC: signer certificate validity end. */
    BSL_TIME after = {.year = 2040, .month = 1, .day = 1};
    /* 15: common-name buffer length including the terminating NUL. */
    HITLS_X509_DN name = {BSL_CID_AT_COMMONNAME, (uint8_t *)"OCSP request CA", 15};
    HITLS_X509_ExtBCons bc = {true, true, -1}; /* -1: omit the CA path-length constraint. */
    HITLS_X509_ExtKeyUsage ku = {true, HITLS_X509_EXT_KU_DIGITAL_SIGN | HITLS_X509_EXT_KU_KEY_CERT_SIGN};
    int32_t version = HITLS_X509_VERSION_3;
    uint8_t serial = 1;
    BSL_Buffer encoded = {0};
    int certMd = md;
    int parameter = 0;
    bool success = false;

    *cert = HITLS_X509_CertNew();
    dn = HITLS_X509_DnListNew();
    ASSERT_TRUE(*cert != NULL && dn != NULL);
    ASSERT_EQ(HITLS_X509_AddDnName(dn, &name, 1), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(*cert, HITLS_X509_SET_VERSION, &version, sizeof(version)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(*cert, HITLS_X509_SET_SERIALNUM, &serial, sizeof(serial)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(*cert, HITLS_X509_SET_BEFORE_TIME, &before, sizeof(before)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(*cert, HITLS_X509_SET_AFTER_TIME, &after, sizeof(after)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(*cert, HITLS_X509_SET_SUBJECT_DN, dn, sizeof(BslList)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(*cert, HITLS_X509_SET_ISSUER_DN, dn, sizeof(BslList)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(*cert, HITLS_X509_SET_PUBKEY, subjectKey, sizeof(void *)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(*cert, HITLS_X509_EXT_SET_BCONS, &bc, sizeof(bc)), 0);
    ASSERT_EQ(HITLS_X509_CertCtrl(*cert, HITLS_X509_EXT_SET_KUSAGE, &ku, sizeof(ku)), 0);
    if (CRYPT_EAL_PkeyGetId(key) == CRYPT_PKEY_COMPOSITE) {
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_GET_PARAID, &parameter, sizeof(parameter)), 0);
        if (parameter == CRYPT_COMPOSITE_MLDSA44_ED25519_SHA512) {
            certMd = CRYPT_MD_SHA512;
        }
    }
    ASSERT_EQ(HITLS_X509_CertSign(certMd, key, NULL, *cert), 0);
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, *cert, &encoded), 0);
    success = true;
EXIT:
    HITLS_X509_DnListFree(dn);
    BSL_SAL_Free(encoded.data);
    return success;
}

static void KeepCert(void *cert)
{
    (void)cert;
}

/* Read one TLV from generated wire bytes, independent of OCSP object layouts. */
static inline bool ReadTlv(BSL_Buffer *input, uint8_t *tag, BSL_Buffer *value)
{
    uint8_t *cursor = input->data;
    uint32_t remaining = input->dataLen, len = 0;

    if (input->dataLen < 2) { /* 2: minimum TLV header size, one tag byte and one length byte. */
        return false;
    }
    *tag = cursor[0];
    if (BSL_ASN1_DecodeTagLen(*tag, &cursor, &remaining, &len) != BSL_SUCCESS) {
        return false;
    }
    *value = (BSL_Buffer){cursor, len};
    input->data = cursor + len;
    input->dataLen = remaining - len;
    return true;
}

static inline int32_t FailSign(const CRYPT_EAL_PkeyCtx *key, CRYPT_MD_AlgId md, const uint8_t *data,
    uint32_t len, uint8_t *sig, uint32_t *sigLen)
{
    (void)key;
    (void)md;
    (void)data;
    (void)len;
    (void)sig;
    (void)sigLen;
    g_injected = true;
    return BSL_MALLOC_FAIL;
}

static inline BslList *FailList(int32_t size)
{
    (void)size;
    g_injected = true;
    return NULL;
}
