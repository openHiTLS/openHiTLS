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

#include <unistd.h>
#include <stdlib.h>
#include <pthread.h>
#include <string.h>

#include "bsl_sal.h"
#include "bsl_asn1_internal.h"
#include "bsl_pem_internal.h"
#include "bsl_err.h"
#include "bsl_log.h"
#include "bsl_init.h"
#include "sal_file.h"
#include "eal_pkey_local.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_cipher.h"
#include "crypt_errno.h"
#include "crypt_eal_codecs.h"
#include "crypt_eal_init.h"
#include "crypt_eal_md.h"
#include "crypt_codecskey_local.h"
#include "crypt_codecskey.h"
#include "crypt_util_rand.h"
#include "bsl_obj_internal.h"
#include "crypt_eal_rand.h"
#include "bsl_params.h"
#include "crypt_params_key.h"
#include "stub_utils.h"

/* END_HEADER */

#ifdef HITLS_CRYPTO_PROVIDER
STUB_DEFINE_RET1(void *, BSL_SAL_Malloc, uint32_t);
#endif

// clang-format off
/* They are placed in their respective implementations and belong to specific applications, not asn1 modules */
#define BSL_ASN1_CTX_SPECIFIC_TAG_VER       0
#define BSL_ASN1_CTX_SPECIFIC_TAG_ISSUERID  1
#define BSL_ASN1_CTX_SPECIFIC_TAG_SUBJECTID 2
#define BSL_ASN1_CTX_SPECIFIC_TAG_EXTENSION 3

BSL_ASN1_TemplateItem rsaPrvTempl[] = {
 {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 0}, /* seq */
  {BSL_ASN1_TAG_INTEGER, 0, 1}, /* version */
  {BSL_ASN1_TAG_INTEGER, 0, 1}, /* n */
  {BSL_ASN1_TAG_INTEGER, 0, 1}, /* e */
  {BSL_ASN1_TAG_INTEGER, 0, 1}, /* d */
  {BSL_ASN1_TAG_INTEGER, 0, 1}, /* p */
  {BSL_ASN1_TAG_INTEGER, 0, 1}, /* q */
  {BSL_ASN1_TAG_INTEGER, 0, 1}, /* d mod (p-1) */
  {BSL_ASN1_TAG_INTEGER, 0, 1}, /* d mod (q-1) */
  {BSL_ASN1_TAG_INTEGER, 0, 1}, /* q^-1 mod p */
  {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
  BSL_ASN1_FLAG_OPTIONAL | BSL_ASN1_FLAG_HEADERONLY | BSL_ASN1_FLAG_SAME, 1}, /* OtherPrimeInfos OPTIONAL */
   {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 2}, /* OtherPrimeInfo */
    {BSL_ASN1_TAG_INTEGER, 0, 3}, /* ri */
    {BSL_ASN1_TAG_INTEGER, 0, 3}, /* di */
    {BSL_ASN1_TAG_INTEGER, 0, 3} /* ti */
};

typedef enum {
    RSA_PRV_VERSION_IDX = 0,
    RSA_PRV_N_IDX = 1,
    RSA_PRV_E_IDX = 2,
    RSA_PRV_D_IDX = 3,
    RSA_PRV_P_IDX = 4,
    RSA_PRV_Q_IDX = 5,
    RSA_PRV_DP_IDX = 6,
    RSA_PRV_DQ_IDX = 7,
    RSA_PRV_QINV_IDX = 8,
    RSA_PRV_OTHER_PRIME_IDX = 9
} RSA_PRV_TEMPL_IDX;
// clang-format on

#define BSL_ASN1_TIME_UTC_1 14
#define BSL_ASN1_TIME_UTC_2 15

#define BSL_ASN1_ID_ANY_1 7
#define BSL_ASN1_ID_ANY_2 24
#define BSL_ASN1_ID_ANY_3 34

int32_t BSL_ASN1_CertTagGetOrCheck(int32_t type, uint32_t idx, void *data, void *expVal)
{
    switch (type) {
        case BSL_ASN1_TYPE_CHECK_CHOICE_TAG: {
            if (idx == BSL_ASN1_TIME_UTC_1 || idx == BSL_ASN1_TIME_UTC_2) {
                uint8_t tag = *(uint8_t *)data;
                if (tag & BSL_ASN1_TAG_UTCTIME || tag & BSL_ASN1_TAG_GENERALIZEDTIME) {
                    *(uint8_t *)expVal = tag;
                    return BSL_SUCCESS;
                }
            }
            return BSL_ASN1_FAIL;
        }
        case BSL_ASN1_TYPE_GET_ANY_TAG: {
            BSL_ASN1_Buffer *param = (BSL_ASN1_Buffer *)data;
            BslOidString oidStr = {param->len, (char *)param->buff, 0};
            BslCid cid = BSL_OBJ_GetCID(&oidStr);
            if (idx == BSL_ASN1_ID_ANY_1 || idx == BSL_ASN1_ID_ANY_3) {
                if (cid == BSL_CID_RSASSAPSS) {
                    // note: any It can be encoded empty or it can be null
                    *(uint8_t *)expVal = BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE;
                    return BSL_SUCCESS;
                } else {
                    *(uint8_t *)expVal = BSL_ASN1_TAG_NULL; // is null
                    return BSL_SUCCESS;
                }
            }
            if (idx == BSL_ASN1_ID_ANY_2) {
                if (cid == BSL_CID_EC_PUBLICKEY) {
                    // note: any It can be encoded empty or it can be null
                    *(uint8_t *)expVal = BSL_ASN1_TAG_OBJECT_ID;
                    return BSL_SUCCESS;
                } else { //
                    *(uint8_t *)expVal = BSL_ASN1_TAG_NULL; // is null
                    return BSL_SUCCESS;
                }
                return BSL_ASN1_FAIL;
            }
        }
        default:
            break;
    }
    return BSL_ASN1_FAIL;
}

int32_t BSL_ASN1_SubKeyInfoTagGetOrCheck(int32_t type, int32_t idx, void *data, void *expVal)
{
    switch (type) {
        case BSL_ASN1_TYPE_CHECK_CHOICE_TAG: {
            if (idx == BSL_ASN1_TIME_UTC_1 || idx == BSL_ASN1_TIME_UTC_2) {
                uint8_t tag = *(uint8_t *)data;
                if (tag & BSL_ASN1_TAG_UTCTIME || tag & BSL_ASN1_TAG_GENERALIZEDTIME) {
                    return BSL_SUCCESS;
                }
            }
            return BSL_ASN1_FAIL;
        }
        case BSL_ASN1_TYPE_GET_ANY_TAG: {
            BSL_ASN1_Buffer *param = (BSL_ASN1_Buffer *)data;
            BslOidString oidStr = {param->len, (char *)param->buff, 0};
            BslCid cid = BSL_OBJ_GetCID(&oidStr);
            if (cid == BSL_CID_EC_PUBLICKEY) {
                // note: any It can be encoded empty or it can be null
                *(uint8_t *)expVal = BSL_ASN1_TAG_OBJECT_ID;
                return BSL_SUCCESS;
            } else { //
                *(uint8_t *)expVal = BSL_ASN1_TAG_NULL; // is null
                return BSL_SUCCESS;
            }
        }
        default:
            break;
    }
    return BSL_ASN1_FAIL;
}

static int32_t ReadCert(const char *path, uint8_t **buff, uint32_t *len)
{
    size_t readLen;
    size_t fileLen = 0;
    int32_t ret = BSL_SAL_FileLength(path, &fileLen);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    bsl_sal_file_handle stream = NULL;
    ret = BSL_SAL_FileOpen(&stream, path, "rb");
    if (ret != BSL_SUCCESS) {
        return ret;
    }

    uint8_t *fileBuff = BSL_SAL_Malloc(fileLen);
    if (fileBuff == NULL) {
        BSL_SAL_FileClose(stream);
        return BSL_MALLOC_FAIL;
    }
    do {
        ret = BSL_SAL_FileRead(stream, fileBuff, 1, fileLen, &readLen);
        BSL_SAL_FileClose(stream);
        if (ret != BSL_SUCCESS) {
            break;
        }

        *buff = fileBuff;
        *len = (uint32_t)fileLen;
        return ret;
    } while (0);
    BSL_SAL_FREE(fileBuff);
    return ret;
}

static int32_t RandFunc(uint8_t *randNum, uint32_t randLen)
{
    for (uint32_t i = 0; i < randLen; i++) {
        randNum[i] = (uint8_t)rand();
    }

    return 0;
}

static int32_t RandFuncEx(void *libCtx, uint8_t *randNum, uint32_t randLen)
{
    (void)libCtx;
    for (uint32_t i = 0; i < randLen; i++) {
        randNum[i] = (uint8_t)rand();
    }

    return 0;
}

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_RSA_PRV_TC001(char *path, Hex *version, Hex *n, Hex *e, Hex *d, Hex *p, Hex *q, Hex *dp,
                                      Hex *dq, Hex *qinv, int mdId, Hex *msg, Hex *sign)
{
    uint32_t fileLen = 0;
    uint8_t *fileBuff = NULL;
    int32_t ret = ReadCert(path, &fileBuff, &fileLen);
    ASSERT_EQ(ret, BSL_SUCCESS);
    uint8_t *rawBuff = fileBuff;
    uint8_t *signdata = NULL;

    BSL_ASN1_Buffer asnArr[RSA_PRV_OTHER_PRIME_IDX + 1] = {0};
    BSL_ASN1_Template templ = {rsaPrvTempl, sizeof(rsaPrvTempl) / sizeof(rsaPrvTempl[0])};
    ret = BSL_ASN1_DecodeTemplate(&templ, BSL_ASN1_CertTagGetOrCheck, &fileBuff, &fileLen, asnArr,
                                  RSA_PRV_OTHER_PRIME_IDX + 1);
    ASSERT_EQ(ret, BSL_SUCCESS);
    ASSERT_EQ(fileLen, 0);
    // version
    if (version->len != 0) {
        ASSERT_EQ_LOG("version compare tag", asnArr[RSA_PRV_VERSION_IDX].tag, BSL_ASN1_TAG_INTEGER);
        ASSERT_COMPARE("version compare", version->x, version->len, asnArr[RSA_PRV_VERSION_IDX].buff,
                       asnArr[RSA_PRV_VERSION_IDX].len);
    }

    // n
    ASSERT_EQ_LOG("n compare tag", asnArr[RSA_PRV_N_IDX].tag, BSL_ASN1_TAG_INTEGER);
    ASSERT_COMPARE("n compare", n->x, n->len, asnArr[RSA_PRV_N_IDX].buff, asnArr[RSA_PRV_N_IDX].len);

    // e
    ASSERT_EQ_LOG("e compare tag", asnArr[RSA_PRV_E_IDX].tag, BSL_ASN1_TAG_INTEGER);
    ASSERT_COMPARE("e compare", e->x, e->len, asnArr[RSA_PRV_E_IDX].buff, asnArr[RSA_PRV_E_IDX].len);

    // d
    ASSERT_EQ_LOG("d compare tag", asnArr[RSA_PRV_D_IDX].tag, BSL_ASN1_TAG_INTEGER);
    ASSERT_COMPARE("d compare", d->x, d->len, asnArr[RSA_PRV_D_IDX].buff, asnArr[RSA_PRV_D_IDX].len);
    // p
    ASSERT_EQ_LOG("p compare tag", asnArr[RSA_PRV_P_IDX].tag, BSL_ASN1_TAG_INTEGER);
    ASSERT_COMPARE("p compare", p->x, p->len, asnArr[RSA_PRV_P_IDX].buff, asnArr[RSA_PRV_P_IDX].len);
    // q
    ASSERT_EQ_LOG("q compare tag", asnArr[RSA_PRV_Q_IDX].tag, BSL_ASN1_TAG_INTEGER);
    ASSERT_COMPARE("q compare", q->x, q->len, asnArr[RSA_PRV_Q_IDX].buff, asnArr[RSA_PRV_Q_IDX].len);
    // d mod (p-1)
    ASSERT_EQ_LOG("dp compare tag", asnArr[RSA_PRV_DP_IDX].tag, BSL_ASN1_TAG_INTEGER);
    ASSERT_COMPARE("dp compare", dp->x, dp->len, asnArr[RSA_PRV_DP_IDX].buff, asnArr[RSA_PRV_DP_IDX].len);
    // d mod (q-1)
    ASSERT_EQ_LOG("dq compare tag", asnArr[RSA_PRV_DQ_IDX].tag, BSL_ASN1_TAG_INTEGER);
    ASSERT_COMPARE("dq compare", dq->x, dq->len, asnArr[RSA_PRV_DQ_IDX].buff, asnArr[RSA_PRV_DQ_IDX].len);
    // qinv
    ASSERT_EQ_LOG("qinv compare tag", asnArr[RSA_PRV_QINV_IDX].tag, BSL_ASN1_TAG_INTEGER);
    ASSERT_COMPARE("qinv compare", qinv->x, qinv->len, asnArr[RSA_PRV_QINV_IDX].buff, asnArr[RSA_PRV_QINV_IDX].len);

    // create
    CRYPT_EAL_PkeyPrv rsaPrv = {0};
    rsaPrv.id = CRYPT_PKEY_RSA;
    rsaPrv.key.rsaPrv.d = asnArr[RSA_PRV_D_IDX].buff;
    rsaPrv.key.rsaPrv.dLen = asnArr[RSA_PRV_D_IDX].len;
    rsaPrv.key.rsaPrv.n = asnArr[RSA_PRV_N_IDX].buff;
    rsaPrv.key.rsaPrv.nLen = asnArr[RSA_PRV_N_IDX].len;
    rsaPrv.key.rsaPrv.e = asnArr[RSA_PRV_E_IDX].buff;
    rsaPrv.key.rsaPrv.eLen = asnArr[RSA_PRV_E_IDX].len;
    rsaPrv.key.rsaPrv.p = asnArr[RSA_PRV_P_IDX].buff;
    rsaPrv.key.rsaPrv.pLen = asnArr[RSA_PRV_P_IDX].len;
    rsaPrv.key.rsaPrv.q = asnArr[RSA_PRV_Q_IDX].buff;
    rsaPrv.key.rsaPrv.qLen = asnArr[RSA_PRV_Q_IDX].len;
    rsaPrv.key.rsaPrv.dP = asnArr[RSA_PRV_DP_IDX].buff;
    rsaPrv.key.rsaPrv.dPLen = asnArr[RSA_PRV_DP_IDX].len;
    rsaPrv.key.rsaPrv.dQ = asnArr[RSA_PRV_DQ_IDX].buff;
    rsaPrv.key.rsaPrv.dQLen = asnArr[RSA_PRV_DQ_IDX].len;
    rsaPrv.key.rsaPrv.qInv = asnArr[RSA_PRV_QINV_IDX].buff;
    rsaPrv.key.rsaPrv.qInvLen = asnArr[RSA_PRV_QINV_IDX].len;

    CRYPT_EAL_PkeyCtx *pkeyCtx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    ASSERT_TRUE(pkeyCtx != NULL);
    int32_t pkcsv15 = mdId;
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(pkeyCtx, &rsaPrv), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkeyCtx, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15)), 0);

    /* Malloc signature buffer */
    uint32_t signLen = CRYPT_EAL_PkeyGetSignLen(pkeyCtx);
    signdata = (uint8_t *)BSL_SAL_Malloc(signLen);
    ASSERT_TRUE(signdata != NULL);
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySign(pkeyCtx, mdId, msg->x, msg->len, signdata, &signLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("CRYPT_EAL_PkeySign Compare", sign->x, sign->len, signdata, signLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(signdata);
    BSL_SAL_FREE(rawBuff);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_PUBKEY_FILE_TC001(char *path, int fileType, int mdId, Hex *msg, Hex *sign)
{
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    CRYPT_EAL_PkeyCtx *reDecPkeyCtx = NULL;
    BSL_Buffer reEnc = {0};
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    if (fileType == CRYPT_PUBKEY_RSA || CRYPT_EAL_PkeyGetId(pkeyCtx) == CRYPT_PKEY_RSA) {
        int32_t pkcsv15 = mdId;
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkeyCtx, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15)),
                  0);
    }

    /* verify signature */
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(pkeyCtx, mdId, msg->x, msg->len, sign->x, sign->len), CRYPT_SUCCESS);

    /* re-encode current pubkey, decode again, then verify again */
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &reEnc), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, fileType, &reEnc, NULL, 0, &reDecPkeyCtx), CRYPT_SUCCESS);
    if (fileType == CRYPT_PUBKEY_RSA || CRYPT_EAL_PkeyGetId(reDecPkeyCtx) == CRYPT_PKEY_RSA) {
        int32_t pkcsv15_2 = mdId;
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(reDecPkeyCtx, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15_2, sizeof(pkcsv15_2)),
                  0);
    }
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(reDecPkeyCtx, mdId, msg->x, msg->len, sign->x, sign->len), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    CRYPT_EAL_PkeyFreeCtx(reDecPkeyCtx);
    BSL_SAL_FREE(reEnc.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_SUBPUBKEY_TC001(int encodeType, Hex *subKeyInfo)
{
    (void)encodeType;
    CRYPT_EAL_PkeyCtx *pctx = NULL;
    ASSERT_EQ(CRYPT_EAL_ParseAsn1SubPubkey(NULL, NULL, subKeyInfo->x, subKeyInfo->len, (void **)&pctx, false), 0);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pctx);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_SUBPUBKEY_UNUSED_BITS_TC001(int encodeType, Hex *subKeyInfo)
{
    (void)encodeType;
    CRYPT_DECODE_SubPubkeyInfo subPubkeyInfo = {0};
    CRYPT_EAL_PkeyCtx *pctx = NULL;

    ASSERT_EQ(CRYPT_DECODE_SubPubkey(subKeyInfo->x, subKeyInfo->len, NULL, &subPubkeyInfo, false),
        CRYPT_DECODE_NO_SUPPORT_FORMAT);
    ASSERT_EQ(CRYPT_EAL_ParseAsn1SubPubkey(NULL, NULL, subKeyInfo->x, subKeyInfo->len, (void **)&pctx, false),
        CRYPT_DECODE_NO_SUPPORT_FORMAT);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pctx);
    TestErrClear();
}
/* END_CASE */

static int32_t DecodeKeyFile(int isProvider, const char *path, int format, const char *formatStr, int fileType,
    const char *fileTypeStr, uint8_t *pwd, uint32_t pwdLen, CRYPT_EAL_PkeyCtx **pkeyCtx)
{
#ifdef HITLS_CRYPTO_PROVIDER
    (void)format;
    (void)fileType;
    if (isProvider) {
        BSL_Buffer pwdBuff = {pwd, pwdLen};
        return CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, BSL_CID_UNKNOWN, formatStr, fileTypeStr, path,
            &pwdBuff, pkeyCtx);
    }
    else
#endif
    {
        (void)isProvider;
        (void)formatStr;
        (void)fileTypeStr;
        return CRYPT_EAL_DecodeFileKey(format, fileType, path, pwd, pwdLen, pkeyCtx);
    }
}

static int32_t DecodeKeyBuff(int isProvider, BSL_Buffer *encode, int format, const char *formatStr, int fileType,
    const char *fileTypeStr, uint8_t *pwd, uint32_t pwdLen, CRYPT_EAL_PkeyCtx **pkeyCtx)
{
#ifdef HITLS_CRYPTO_PROVIDER
    (void)format;
    (void)fileType;
    if (isProvider) {
        BSL_Buffer pwdBuff = {pwd, pwdLen};
        return CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, formatStr, fileTypeStr, encode,
            &pwdBuff, pkeyCtx);
    } else
#endif
    {
        (void)isProvider;
        (void)formatStr;
        (void)fileTypeStr;
        return CRYPT_EAL_DecodeBuffKey(format, fileType, encode, pwd, pwdLen, pkeyCtx);
    }
}

#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_KEY_ENCODE) && defined(HITLS_CRYPTO_KEY_DECODE)
static uint8_t g_rsaNoCrtPubExp[] = {0x01, 0x00, 0x01};

static int32_t GenerateRsaNoCrtKey(CRYPT_EAL_PkeyCtx **noCrtKey)
{
    CRYPT_EAL_PkeyCtx *fullKey = NULL;
    CRYPT_EAL_PkeyCtx *tmpKey = NULL;
    uint8_t *keyBuf = NULL;
    uint32_t keyLen;
    int32_t ret = CRYPT_SUCCESS;

    CRYPT_EAL_PkeyPara para = {0};
    para.id = CRYPT_PKEY_RSA;
    para.para.rsaPara.e = g_rsaNoCrtPubExp;
    para.para.rsaPara.eLen = sizeof(g_rsaNoCrtPubExp);
    para.para.rsaPara.bits = 1024;

    fullKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    tmpKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    if (fullKey == NULL || tmpKey == NULL) {
        ret = CRYPT_MEM_ALLOC_FAIL;
        goto EXIT;
    }
    ret = CRYPT_EAL_PkeySetPara(fullKey, &para);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }
    ret = CRYPT_EAL_PkeyGen(fullKey);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }

    keyLen = CRYPT_EAL_PkeyGetKeyLen(fullKey);
    keyBuf = BSL_SAL_Malloc(keyLen * 3);
    if (keyBuf == NULL) {
        ret = CRYPT_MEM_ALLOC_FAIL;
        goto EXIT;
    }

    CRYPT_EAL_PkeyPrv prv = {0};
    prv.id = CRYPT_PKEY_RSA;
    prv.key.rsaPrv.n = keyBuf;
    prv.key.rsaPrv.nLen = keyLen;
    prv.key.rsaPrv.d = keyBuf + keyLen;
    prv.key.rsaPrv.dLen = keyLen;
    prv.key.rsaPrv.e = keyBuf + keyLen * 2;
    prv.key.rsaPrv.eLen = keyLen;
    ret = CRYPT_EAL_PkeyGetPrv(fullKey, &prv);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }

    CRYPT_EAL_PkeyPub pub = {0};
    pub.id = CRYPT_PKEY_RSA;
    pub.key.rsaPub.n = prv.key.rsaPrv.n;
    pub.key.rsaPub.nLen = prv.key.rsaPrv.nLen;
    pub.key.rsaPub.e = prv.key.rsaPrv.e;
    pub.key.rsaPub.eLen = prv.key.rsaPrv.eLen;
    ret = CRYPT_EAL_PkeySetPub(tmpKey, &pub);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }
    ret = CRYPT_EAL_PkeySetPrv(tmpKey, &prv);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }

    *noCrtKey = tmpKey;
    tmpKey = NULL;
    ret = CRYPT_SUCCESS;

EXIT:
    CRYPT_EAL_PkeyFreeCtx(fullKey);
    CRYPT_EAL_PkeyFreeCtx(tmpKey);
    BSL_SAL_ClearFree(keyBuf, keyBuf == NULL ? 0 : keyLen * 3);
    return ret;
}

static int32_t GenerateRsaNdOnlyKey(CRYPT_EAL_PkeyCtx **ndKey)
{
    CRYPT_EAL_PkeyCtx *fullKey = NULL;
    CRYPT_EAL_PkeyCtx *tmpKey = NULL;
    uint8_t *keyBuf = NULL;
    uint32_t keyLen = 0;
    int32_t ret = CRYPT_SUCCESS;

    CRYPT_EAL_PkeyPara para = {0};
    para.id = CRYPT_PKEY_RSA;
    para.para.rsaPara.e = g_rsaNoCrtPubExp;
    para.para.rsaPara.eLen = sizeof(g_rsaNoCrtPubExp);
    para.para.rsaPara.bits = 1024;

    fullKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    tmpKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    if (fullKey == NULL || tmpKey == NULL) {
        ret = CRYPT_MEM_ALLOC_FAIL;
        goto EXIT;
    }
    ret = CRYPT_EAL_PkeySetPara(fullKey, &para);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }
    ret = CRYPT_EAL_PkeyGen(fullKey);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }

    keyLen = CRYPT_EAL_PkeyGetKeyLen(fullKey);
    keyBuf = BSL_SAL_Malloc(keyLen * 2); // n and d
    if (keyBuf == NULL) {
        ret = CRYPT_MEM_ALLOC_FAIL;
        goto EXIT;
    }

    CRYPT_EAL_PkeyPrv prv = {0};
    prv.id = CRYPT_PKEY_RSA;
    prv.key.rsaPrv.n = keyBuf;
    prv.key.rsaPrv.nLen = keyLen;
    prv.key.rsaPrv.d = keyBuf + keyLen;
    prv.key.rsaPrv.dLen = keyLen;
    ret = CRYPT_EAL_PkeyGetPrv(fullKey, &prv);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }

    ret = CRYPT_EAL_PkeySetPrv(tmpKey, &prv);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }

    *ndKey = tmpKey;
    tmpKey = NULL;
    ret = CRYPT_SUCCESS;
EXIT:
    CRYPT_EAL_PkeyFreeCtx(fullKey);
    CRYPT_EAL_PkeyFreeCtx(tmpKey);
    BSL_SAL_ClearFree(keyBuf, keyBuf == NULL ? 0 : keyLen * 2);
    return ret;
}

static void RsaNoCrtEncDec(CRYPT_EAL_PkeyCtx *noCrtKey, int isProvider, int keyType, const char *keyTypeStr,
    const CRYPT_EncodeParam *encodeParam, uint8_t *pwd, uint32_t pwdLen)
{
    CRYPT_EAL_PkeyCtx *decodedKey = NULL;
    CRYPT_EAL_PkeyCtx *reDecodedKey = NULL;
    BSL_Buffer encode = {0};
    BSL_Buffer reEncode = {0};

    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(noCrtKey, encodeParam, BSL_FORMAT_ASN1, keyType, &encode), CRYPT_SUCCESS);
    ASSERT_EQ(DecodeKeyBuff(isProvider, &encode, BSL_FORMAT_ASN1, "ASN1", keyType, keyTypeStr, pwd, pwdLen,
        &decodedKey), CRYPT_SUCCESS);
    ASSERT_TRUE(decodedKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(decodedKey), CRYPT_PKEY_RSA);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(decodedKey, encodeParam, BSL_FORMAT_ASN1, keyType, &reEncode), CRYPT_SUCCESS);
    if (keyType != CRYPT_PRIKEY_PKCS8_ENCRYPT) {
        ASSERT_COMPARE("rsa no-crt encode compare", encode.data, encode.dataLen, reEncode.data, reEncode.dataLen);
    }

EXIT:
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    CRYPT_EAL_PkeyFreeCtx(reDecodedKey);
    BSL_SAL_ClearFree(encode.data, encode.dataLen);
    BSL_SAL_ClearFree(reEncode.data, reEncode.dataLen);
}
#endif

/**
 * @test SDV_CRYPT_EAL_RSA_NO_CRT_PRIKEY_ENCDEC_TC001
 * @title RSA no-CRT private key encode/decode
 * @brief
 *    1. Generate an RSA key and rebuild it with n/e/d only.
 *    2. Encode the no-CRT key as unencrypted PKCS#8, encrypted PKCS#8, and PKCS#1.
 *    3. Decode each key through the selected decoder path and re-encode it.
 * @expect
 *    1. Encoding succeeds.
 *    2. Decoding succeeds for RSA private keys whose CRT fields are encoded as INTEGER 0.
 *    3. Re-encoding succeeds.
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_RSA_NO_CRT_PRIKEY_ENCDEC_TC001(int isProvider)
{
#ifndef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        SKIP_TEST();
    }
#endif
#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_KEY_ENCODE) && defined(HITLS_CRYPTO_KEY_DECODE)
    CRYPT_EAL_PkeyCtx *noCrtKey = NULL;
    uint8_t pwd[] = {0x31, 0x32, 0x33, 0x34};
    CRYPT_Pbkdf2Param param = {
        .pbesId = BSL_CID_PBES2,
        .pbkdfId = BSL_CID_PBKDF2,
        .hmacId = CRYPT_MAC_HMAC_SHA256,
        .symId = CRYPT_CIPHER_AES256_CBC,
        .saltLen = 16,
        .pwd = pwd,
        .pwdLen = sizeof(pwd),
        .itCnt = 2048
    };
    CRYPT_EncodeParam paramEx = {CRYPT_DERIVE_PBKDF2, &param};

    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ASSERT_EQ(GenerateRsaNoCrtKey(&noCrtKey), CRYPT_SUCCESS);
    RsaNoCrtEncDec(noCrtKey, isProvider, CRYPT_PRIKEY_PKCS8_UNENCRYPT, "PRIKEY_PKCS8_UNENCRYPT", NULL, NULL, 0);
    RsaNoCrtEncDec(noCrtKey, isProvider, CRYPT_PRIKEY_PKCS8_ENCRYPT, "PRIKEY_PKCS8_ENCRYPT", &paramEx, pwd,
        sizeof(pwd));
    RsaNoCrtEncDec(noCrtKey, isProvider, CRYPT_PRIKEY_RSA, "PRIKEY_RSA", NULL, NULL, 0);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(noCrtKey);
    TestRandDeInit();
#else
    (void)isProvider;
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_RSA_ND_PRIKEY_ENCODE_REJECT_TC001
 * @title RSA private key encoding rejects n/d only keys
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_RSA_ND_PRIKEY_ENCODE_REJECT_TC001(void)
{
#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_KEY_ENCODE) && defined(HITLS_CRYPTO_KEY_DECODE)
    CRYPT_EAL_PkeyCtx *ndKey = NULL;
    BSL_Buffer encode = {0};
    uint8_t pwd[] = {0x31, 0x32, 0x33, 0x34};
    CRYPT_Pbkdf2Param param = {
        .pbesId = BSL_CID_PBES2,
        .pbkdfId = BSL_CID_PBKDF2,
        .hmacId = CRYPT_MAC_HMAC_SHA256,
        .symId = CRYPT_CIPHER_AES256_CBC,
        .saltLen = 16,
        .pwd = pwd,
        .pwdLen = sizeof(pwd),
        .itCnt = 2048
    };
    CRYPT_EncodeParam paramEx = {CRYPT_DERIVE_PBKDF2, &param};

    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ASSERT_EQ(GenerateRsaNdOnlyKey(&ndKey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(ndKey, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_RSA, &encode),
        CRYPT_RSA_ERR_INPUT_VALUE);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(ndKey, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encode),
        CRYPT_RSA_ERR_INPUT_VALUE);
#if defined(HITLS_CRYPTO_KEY_EPKI)
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(ndKey, &paramEx, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_ENCRYPT, &encode),
        CRYPT_RSA_ERR_INPUT_VALUE);
#endif
EXIT:
    CRYPT_EAL_PkeyFreeCtx(ndKey);
    TestRandDeInit();
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_DECODE_PEM_PUBKEY_INPUT_IMMUTABLE_TC001
 * @title PEM public-key decoding does not modify the input buffer descriptor
 *
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_DECODE_PEM_PUBKEY_INPUT_IMMUTABLE_TC001(char *path, int fileType)
{
    uint8_t *fileData = NULL;
    uint32_t fileLen = 0;
    BSL_Buffer encode = {0};
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    ASSERT_EQ(BSL_SAL_ReadFile(path, &fileData, &fileLen), BSL_SUCCESS);
    ASSERT_TRUE(fileData != NULL && fileLen > 0);

    encode.data = fileData;
    encode.dataLen = fileLen;
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_PEM, fileType, &encode, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(pkeyCtx != NULL);
    /*
     * encode is an input-only parameter. Its descriptor must still identify the allocation returned by
     * BSL_SAL_ReadFile so the caller can release that allocation safely after decoding.
     */
    ASSERT_TRUE(encode.data == fileData);
    ASSERT_EQ(encode.dataLen, fileLen);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_Free(fileData);
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_DECODE_BUFF_INPUT_IMMUTABLE_TC001
 * @title Key decoding does not modify input buffer descriptors on successful parse paths
 *
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_DECODE_BUFF_INPUT_IMMUTABLE_TC001(int isProvider, char *path, int format, char *formatStr,
    int fileType, char *fileTypeStr)
{
#ifndef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        (void)path;
        (void)format;
        (void)formatStr;
        (void)fileType;
        (void)fileTypeStr;
        SKIP_TEST();
    }
#endif
    uint8_t *fileData = NULL;
    uint32_t fileLen = 0;
    BSL_Buffer encode = {0};
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    ASSERT_EQ(BSL_SAL_ReadFile(path, &fileData, &fileLen), BSL_SUCCESS);
    ASSERT_TRUE(fileData != NULL && fileLen > 0);

    encode.data = fileData;
    encode.dataLen = fileLen;
    ASSERT_EQ(DecodeKeyBuff(isProvider, &encode, format, formatStr, fileType, fileTypeStr, NULL, 0, &pkeyCtx),
        CRYPT_SUCCESS);
    ASSERT_TRUE(pkeyCtx != NULL);
    ASSERT_TRUE(encode.data == fileData);
    ASSERT_EQ(encode.dataLen, fileLen);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_Free(fileData);
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_DECODE_PEM_PRIKEY_INPUT_IMMUTABLE_TC001
 * @title Each PEM private-key decoding branch leaves the input buffer descriptor unchanged
 *
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_DECODE_PEM_PRIKEY_INPUT_IMMUTABLE_TC001(int isProvider, char *path, int fileType,
    char *fileTypeStr, Hex *password)
{
#ifndef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        (void)path;
        (void)fileType;
        (void)fileTypeStr;
        (void)password;
        SKIP_TEST();
    }
#endif
#ifndef HITLS_CRYPTO_RSA
    if (fileType == CRYPT_PRIKEY_RSA) {
        (void)path;
        (void)fileTypeStr;
        (void)password;
        SKIP_TEST();
    }
#endif
#ifndef HITLS_CRYPTO_ECDSA
    if (fileType == CRYPT_PRIKEY_ECC) {
        (void)path;
        (void)fileTypeStr;
        (void)password;
        SKIP_TEST();
    }
#endif
#ifndef HITLS_CRYPTO_KEY_EPKI
    if (fileType == CRYPT_PRIKEY_PKCS8_ENCRYPT) {
        (void)path;
        (void)fileTypeStr;
        (void)password;
        SKIP_TEST();
    }
#endif
    uint8_t *fileData = NULL;
    uint32_t fileLen = 0;
    BSL_Buffer encode = {0};
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    ASSERT_EQ(BSL_SAL_ReadFile(path, &fileData, &fileLen), BSL_SUCCESS);
    ASSERT_TRUE(fileData != NULL && fileLen > 0);

    encode.data = fileData;
    encode.dataLen = fileLen;
    ASSERT_EQ(DecodeKeyBuff(isProvider, &encode, BSL_FORMAT_PEM, "PEM", fileType, fileTypeStr, password->x,
        password->len, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(pkeyCtx != NULL);
    ASSERT_TRUE(encode.data == fileData);
    ASSERT_EQ(encode.dataLen, fileLen);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_Free(fileData);
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_DECODE_PEM_INPUT_IMMUTABLE_ON_ERROR_TC001
 * @title PEM key decoding does not modify input buffer descriptors when ASN.1 parsing fails
 *
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_DECODE_PEM_INPUT_IMMUTABLE_ON_ERROR_TC001(int isProvider, int fileType, char *fileTypeStr)
{
#ifndef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        (void)fileType;
        (void)fileTypeStr;
        SKIP_TEST();
    }
#endif
    static const uint8_t invalidPubPem[] = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
    static const uint8_t invalidRsaPriPem[] =
        "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n";
    static const uint8_t invalidEcPriPem[] =
        "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n";
    static const uint8_t invalidPkcs8PriPem[] =
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    static const uint8_t invalidEncPkcs8PriPem[] =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
    const uint8_t *invalidPem = invalidPubPem;
    uint32_t inputLen = sizeof(invalidPubPem) - 1;
    uint8_t password[] = {0x31, 0x32, 0x33, 0x34};
    uint8_t *pwd = NULL;
    uint32_t pwdLen = 0;

    switch (fileType) {
        case CRYPT_PRIKEY_RSA:
            invalidPem = invalidRsaPriPem;
            inputLen = sizeof(invalidRsaPriPem) - 1;
            break;
        case CRYPT_PRIKEY_ECC:
            invalidPem = invalidEcPriPem;
            inputLen = sizeof(invalidEcPriPem) - 1;
            break;
        case CRYPT_PRIKEY_PKCS8_UNENCRYPT:
            invalidPem = invalidPkcs8PriPem;
            inputLen = sizeof(invalidPkcs8PriPem) - 1;
            break;
        case CRYPT_PRIKEY_PKCS8_ENCRYPT:
            invalidPem = invalidEncPkcs8PriPem;
            inputLen = sizeof(invalidEncPkcs8PriPem) - 1;
            pwd = password;
            pwdLen = sizeof(password);
            break;
        default:
            break;
    }

    uint8_t *input = BSL_SAL_Dump(invalidPem, inputLen);
    BSL_Buffer encode = {input, inputLen};
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    ASSERT_TRUE(input != NULL);
    ASSERT_NE(DecodeKeyBuff(isProvider, &encode, BSL_FORMAT_PEM, "PEM", fileType, fileTypeStr, pwd, pwdLen, &pkeyCtx),
        CRYPT_SUCCESS);
    ASSERT_TRUE(pkeyCtx == NULL);
    ASSERT_TRUE(encode.data == input);
    ASSERT_EQ(encode.dataLen, inputLen);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_Free(input);
}
/* END_CASE */

/**
 * @test SDV_BSL_ASN1_PARSE_PRIKEY_NO_NUL_TERMINATOR_TC001
 * title 1. Test decoding a PEM private-key buffer whose byte after encode.dataLen is nonzero.
 *       2. Verify DecodeBuffKey uses encode.dataLen as the boundary and does not require a trailing '\0'.
 *
 */
/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_PRIKEY_NO_NUL_TERMINATOR_TC001(char *path, int fileType)
{
    uint8_t *fileData = NULL;
    uint32_t fileLen = 0;
    uint8_t *noNulData = NULL;
    BSL_Buffer encode = {0};
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    ASSERT_EQ(BSL_SAL_ReadFile(path, &fileData, &fileLen), BSL_SUCCESS);
    ASSERT_TRUE(fileData != NULL && fileLen > 0);

    /*
     * Test point: build a PEM private-key buffer whose byte after encode.dataLen is nonzero.
     * DecodeBuffKey must parse strictly within encode.dataLen and must not depend on a trailing '\0'.
     */
    noNulData = BSL_SAL_Malloc(strlen((const char *)fileData));
    ASSERT_TRUE(noNulData != NULL);
    memcpy(noNulData, fileData, strlen((const char *)fileData));

    encode.data = noNulData;
    encode.dataLen = strlen((const char *)fileData);
    /* Verify the PEM private key buffer can still be decoded when the out-of-range sentinel is not '\0'. */
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_PEM, fileType, &encode, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(pkeyCtx != NULL);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    if (fileData != NULL) {
        BSL_SAL_CleanseData(fileData, fileLen);
    }
    if (noNulData != NULL) {
        BSL_SAL_CleanseData(noNulData, strlen((const char *)fileData));
    }
    BSL_SAL_Free(fileData);
    BSL_SAL_Free(noNulData);
}
/* END_CASE */

/**
 * @test SDV_BSL_ASN1_PARSE_PRIKEY_UNKNOWN_NO_NUL_TERMINATOR_TC001
 * title 1. Test decoding PEM and DER private-key buffers with UNKNOWN format and UNKNOWN key type.
 *       2. Test both DecodeBuffKey and ProviderDecodeBuffKey use encode.dataLen as the parsing boundary.
 *
 */
/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_PRIKEY_UNKNOWN_NO_NUL_TERMINATOR_TC001(int isProvider, char *path)
{
#ifndef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        (void)path;
        SKIP_TEST();
    }
#endif
    uint8_t *fileData = NULL;
    uint32_t fileLen = 0;
    uint8_t *noNulData = NULL;
    BSL_Buffer encode = {0};
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    ASSERT_EQ(BSL_SAL_ReadFile(path, &fileData, &fileLen), BSL_SUCCESS);
    ASSERT_TRUE(fileData != NULL && fileLen > 0);

    /*
     * Test point: append a nonzero sentinel after dataLen. UNKNOWN format and UNKNOWN key type must identify
     * PEM or DER private-key content from encode.dataLen bytes only, without relying on a trailing '\0'.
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
        CRYPT_RandRegist(RandFunc);
        CRYPT_RandRegistEx(RandFuncEx);
        /* Test point: provider format NULL and type NULL map to UNKNOWN format and UNKNOWN key type. */
        ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, NULL, NULL, &encode, NULL, &pkeyCtx),
            CRYPT_SUCCESS);
    } else
#endif
    {
        /* Test point: non-provider UNKNOWN format and CRYPT_ENCDEC_UNKNOW auto-detect PEM or DER private keys. */
        ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_UNKNOWN, CRYPT_ENCDEC_UNKNOW, &encode, NULL, 0, &pkeyCtx),
            CRYPT_SUCCESS);
    }
    ASSERT_TRUE(pkeyCtx != NULL);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    if (fileData != NULL) {
        BSL_SAL_CleanseData(fileData, fileLen);
    }
    if (noNulData != NULL) {
        BSL_SAL_CleanseData(noNulData, fileLen + 1);
    }
    BSL_SAL_Free(fileData);
    BSL_SAL_Free(noNulData);
}
/* END_CASE */

/* sign and optional compare in a reusable subroutine */
static int32_t PrikeySign(CRYPT_EAL_PkeyCtx *pkeyCtx, int mdId, int fileType, char *fileTypeStr, Hex *msg, Hex *sign)
{
    int32_t ret = CRYPT_INVALID_KEY;
    uint8_t *signdata = NULL;
    uint32_t signLen = 0;
    int32_t id = CRYPT_EAL_PkeyGetId(pkeyCtx);
    if (fileType == CRYPT_PRIKEY_RSA || strcmp(fileTypeStr, "PRIKEY_RSA") == 0 || id == CRYPT_PKEY_RSA) {
        int32_t pkcsv15 = mdId;
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkeyCtx, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15)), 0);
    }

    signLen = CRYPT_EAL_PkeyGetSignLen(pkeyCtx);
    signdata = (uint8_t *)BSL_SAL_Malloc(signLen);
    ASSERT_TRUE(signdata != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySign(pkeyCtx, mdId, msg->x, msg->len, signdata, &signLen), CRYPT_SUCCESS);

    if (sign->len != 0 && id != CRYPT_PKEY_SM2 && id != CRYPT_PKEY_ECDSA) {
        ASSERT_COMPARE("Signature Compare", sign->x, sign->len, signdata, signLen);
    }

    ret = CRYPT_SUCCESS;
EXIT:
    BSL_SAL_Free(signdata);
    return ret;
}

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_PRIKEY_FILE_TC001(int isProvider, char *path, int fileType, char *fileTypeStr, int mdId,
    Hex *msg, Hex *sign)
{
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    uint8_t *signdata = NULL;
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    /* Re-encode current pkey, decode again, then sign again and verify */
    BSL_Buffer reEnc = {0};
    CRYPT_EAL_PkeyCtx *reDecPkeyCtx = NULL;

    ASSERT_EQ(DecodeKeyFile(isProvider, path, BSL_FORMAT_ASN1, "ASN1", fileType, fileTypeStr, NULL, 0, &pkeyCtx), 0);

    ASSERT_EQ(PrikeySign(pkeyCtx, mdId, fileType, fileTypeStr, msg, sign), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &reEnc), CRYPT_SUCCESS);
    ASSERT_EQ(DecodeKeyBuff(isProvider, &reEnc, BSL_FORMAT_ASN1, "ASN1",
        fileType, fileTypeStr, NULL, 0, &reDecPkeyCtx), 0);
    ASSERT_EQ(PrikeySign(reDecPkeyCtx, mdId, fileType, fileTypeStr, msg, sign), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_Free(signdata);
    CRYPT_EAL_PkeyFreeCtx(reDecPkeyCtx);
    BSL_SAL_FREE(reEnc.data);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
}
/* END_CASE */

/* ecc: get raw prv, compare, check para, sign (no expected sign) */
static int32_t EccPrvSign(CRYPT_EAL_PkeyCtx *pkeyCtx, int mdId, int alg, Hex *msg, Hex *rawKey,
    int paraId)
{
    int32_t ret = CRYPT_INVALID_KEY;
    uint8_t *rawPriKey = NULL;
    uint32_t rawPriKeyLen = 100; /* buffer length used by existing tests */
    uint8_t *signdata = NULL;
    uint32_t signLen = 0;

    rawPriKey = (uint8_t *)BSL_SAL_Calloc(rawPriKeyLen, 1);
    ASSERT_TRUE(rawPriKey != NULL);

    CRYPT_EAL_PkeyPrv pkeyPrv = {0};
    pkeyPrv.id = alg;
    pkeyPrv.key.eccPrv.data = rawPriKey;
    pkeyPrv.key.eccPrv.len = rawPriKeyLen;
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkeyCtx, &pkeyPrv), CRYPT_SUCCESS);
    ASSERT_COMPARE("key cmp", rawKey->x, rawKey->len, rawPriKey, rawKey->len);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(pkeyCtx), alg);
    if (alg != CRYPT_PKEY_SM2) { /* sm2 is null */
        ASSERT_EQ(CRYPT_EAL_PkeyGetParaId(pkeyCtx), paraId);
    }
    /* sign */
    signLen = CRYPT_EAL_PkeyGetSignLen(pkeyCtx);
    signdata = (uint8_t *)BSL_SAL_Malloc(signLen);
    ASSERT_TRUE(signdata != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySign(pkeyCtx, mdId, msg->x, msg->len, signdata, &signLen), CRYPT_SUCCESS);

    ret = CRYPT_SUCCESS;
EXIT:
    BSL_SAL_Free(signdata);
    BSL_SAL_Free(rawPriKey);
    return ret;
}

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_ECCPRIKEY_FILE_TC001(int isProvider, int noPubKey, char *path, int fileType, char *fileTypeStr,
    int mdId, Hex *msg, int alg, Hex *rawKey, int paraId, Hex *expectAsn1)
{
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    BSL_Buffer reEnc = {0};
    CRYPT_EAL_PkeyCtx *reDecPkeyCtx = NULL;
    uint32_t flag = CRYPT_ECC_PRIKEY_NO_PUBKEY;

    ASSERT_EQ(DecodeKeyFile(isProvider, path, BSL_FORMAT_ASN1, "ASN1", fileType, fileTypeStr, NULL, 0, &pkeyCtx), 0);
    ASSERT_EQ(EccPrvSign(pkeyCtx, mdId, alg, msg, rawKey, paraId), CRYPT_SUCCESS);
    if (noPubKey) {
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkeyCtx, CRYPT_CTRL_SET_FLAG, &flag, sizeof(flag)), CRYPT_SUCCESS);
    }

    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &reEnc), CRYPT_SUCCESS);
    if (expectAsn1->len != 0) {
        ASSERT_COMPARE("asn1 compare", reEnc.data, reEnc.dataLen, expectAsn1->x, expectAsn1->len);
    }
    ASSERT_EQ(DecodeKeyBuff(isProvider, &reEnc, BSL_FORMAT_ASN1, "ASN1", fileType, fileTypeStr,
        NULL, 0, &reDecPkeyCtx), 0);
    ASSERT_EQ(EccPrvSign(reDecPkeyCtx, mdId, alg, msg, rawKey, paraId), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    if (noPubKey) {
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(reDecPkeyCtx, CRYPT_CTRL_GET_FLAG, &flag, sizeof(flag)), CRYPT_SUCCESS);
        ASSERT_EQ(flag, CRYPT_ECC_PRIKEY_NO_PUBKEY);
    }

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    CRYPT_EAL_PkeyFreeCtx(reDecPkeyCtx);
    BSL_SAL_FREE(reEnc.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_ECCPRIKEY_FILE_TC002(int isProvider, char *path, int fileType, char *fileTypeStr, Hex *pass,
    int mdId, Hex *msg, int alg, Hex *rawKey, int paraId)
{
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    ASSERT_EQ(DecodeKeyFile(isProvider, path,
        BSL_FORMAT_ASN1, "ASN1", fileType, fileTypeStr, pass->x, pass->len, &pkeyCtx), 0);
    ASSERT_EQ(EccPrvSign(pkeyCtx, mdId, alg, msg, rawKey, paraId), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_25519PRIKEY_FILE_TC001(int alg, char *path, int format, int type, Hex *prv)
{
    uint8_t rawPriKey[32] = {0};
    uint32_t rawPriKeyLen = 32;
    CRYPT_EAL_PkeyPrv pkeyPrv = {0};
    pkeyPrv.id = alg;
    pkeyPrv.key.eccPrv.data = rawPriKey;
    pkeyPrv.key.eccPrv.len = rawPriKeyLen;

    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkeyCtx, &pkeyPrv), CRYPT_SUCCESS);
    ASSERT_COMPARE("key cmp", prv->x, prv->len, pkeyPrv.key.eccPrv.data, pkeyPrv.key.eccPrv.len);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_25519PRIKEY_FILE_TC002(char *path, int format, int type, int ret)
{
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &pkeyCtx), ret);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_25519PRIKEY_FILE_TC003(int alg, char *path, int format, int type, Hex *pub)
{
    uint8_t rawPubKey[32] = {0};
    CRYPT_EAL_PkeyPub pkeyPub = {0};
    pkeyPub.id = alg;
    pkeyPub.key.curve25519Pub.data = rawPubKey;
    pkeyPub.key.curve25519Pub.len = sizeof(rawPubKey);

    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(format, type, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkeyCtx, &pkeyPub), CRYPT_SUCCESS);
    ASSERT_COMPARE("pubkey cmp", pub->x, pub->len, pkeyPub.key.curve25519Pub.data,
        pkeyPub.key.curve25519Pub.len);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_X25519PUBKEY_FILE_TC001(char *path, int fileType, Hex *expect)
{
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_ASN1, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_EQ(fileType, CRYPT_PUBKEY_SUBKEY);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(pkeyCtx), CRYPT_PKEY_X25519);

    uint8_t rawPubKey[32] = {0};
    CRYPT_EAL_PkeyPub pkeyPub = {0};
    pkeyPub.id = CRYPT_PKEY_X25519;
    pkeyPub.key.curve25519Pub.data = rawPubKey;
    pkeyPub.key.curve25519Pub.len = sizeof(rawPubKey);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkeyCtx, &pkeyPub), CRYPT_SUCCESS);
    ASSERT_COMPARE("key cmp", expect->x, expect->len, pkeyPub.key.curve25519Pub.data,
        pkeyPub.key.curve25519Pub.len);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_X25519_EXCH_TC001(char *prvPath, int prvFormat, int prvType,
    char *pubPath, int pubFormat, int pubType)
{
    TestMemInit();
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *prvCtx = NULL;
    CRYPT_EAL_PkeyCtx *pubCtx = NULL;
    CRYPT_EAL_PkeyCtx *peerCtx = NULL;
    uint8_t share1[32] = {0};
    uint8_t share2[32] = {0};
    uint32_t share1Len = sizeof(share1);
    uint32_t share2Len = sizeof(share2);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(prvFormat, prvType, prvPath, NULL, 0, &prvCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(pubFormat, pubType, pubPath, NULL, 0, &pubCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(prvCtx), CRYPT_PKEY_X25519);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(pubCtx), CRYPT_PKEY_X25519);

    peerCtx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_X25519);
    ASSERT_TRUE(peerCtx != NULL);
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(peerCtx), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyComputeShareKey(prvCtx, peerCtx, share1, &share1Len), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyComputeShareKey(peerCtx, pubCtx, share2, &share2Len), CRYPT_SUCCESS);
    ASSERT_EQ(share1Len, share2Len);
    ASSERT_EQ(memcmp(share1, share2, share1Len), 0);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(prvCtx);
    CRYPT_EAL_PkeyFreeCtx(pubCtx);
    CRYPT_EAL_PkeyFreeCtx(peerCtx);
    BSL_GLOBAL_DeInit();
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_ENCPK8_TC001(int isProvider, char *path, int fileType, char *fileTypeStr, Hex *pass,
    int mdId, Hex *msg, Hex *sign)
{
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    uint8_t *signdata = NULL;
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    ASSERT_EQ(DecodeKeyFile(isProvider, path, BSL_FORMAT_ASN1, "ASN1", fileType, fileTypeStr,
        pass->x, pass->len, &pkeyCtx), 0);
    if (fileType == CRYPT_PRIKEY_RSA || CRYPT_EAL_PkeyGetId(pkeyCtx) == CRYPT_PKEY_RSA) {
        int32_t pkcsv15 = mdId;
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkeyCtx, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15)),
                  0);
    }

    /* Malloc signature buffer */
    uint32_t signLen = CRYPT_EAL_PkeyGetSignLen(pkeyCtx);
    signdata = (uint8_t *)BSL_SAL_Malloc(signLen);
    ASSERT_TRUE(signdata != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySign(pkeyCtx, mdId, msg->x, msg->len, signdata, &signLen), CRYPT_SUCCESS);

    if (sign->len != 0) {
        ASSERT_COMPARE("Signature Compare", sign->x, sign->len, signdata, signLen);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_Free(signdata);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_BUFF_TC001(int isProvider, char *typeStr, int type, Hex *pass, Hex *data)
{
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    BSL_Buffer encode = {data->x, data->len};
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    int32_t ret;
#ifdef HITLS_CRYPTO_PROVIDER
    ret = isProvider ? CRYPT_DECODE_ERR_NO_USABLE_DECODER : BSL_ASN1_ERR_DECODE_OID;
#else
    ret = BSL_ASN1_ERR_DECODE_OID;
#endif
    ASSERT_EQ(DecodeKeyBuff(isProvider, &encode, BSL_FORMAT_ASN1, "ASN1", type, typeStr, pass->x, pass->len, &pkeyCtx),
        ret);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_ENCODE_PUBKEY_BUFF_TC001(char *path, int fileType, int isComplete, Hex *asn1)
{
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    BSL_Buffer encodeAsn1 = {0};
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodePubKeyBuffInternal(pkeyCtx, BSL_FORMAT_ASN1,
        fileType, isComplete, &encodeAsn1), CRYPT_SUCCESS);

    ASSERT_COMPARE("asn1 compare.", encodeAsn1.data, encodeAsn1.dataLen, asn1->x, asn1->len);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(encodeAsn1.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_PEM_ENCODE_PUBKEY_BUFF_TC001(char *path, int fileType, int isComplete, char *pemPath)
{
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    BSL_Buffer encodePem = {0};
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodePubKeyBuffInternal(pkeyCtx, BSL_FORMAT_PEM,
        fileType, isComplete, &encodePem), CRYPT_SUCCESS);

    uint8_t *pem = NULL;
    uint32_t pemLen = 0;
    ASSERT_EQ(BSL_SAL_ReadFile(pemPath, &pem, &pemLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("pem compare.", encodePem.data, encodePem.dataLen, pem, pemLen);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(encodePem.data);
    BSL_SAL_FREE(pem);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_ENCODE_PRIKEY_BUFF_TC001(char *path, int fileType, Hex *asn1)
{
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    BSL_Buffer encodeAsn1 = {0};
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &encodeAsn1), CRYPT_SUCCESS);
    ASSERT_COMPARE("asn1 compare.", encodeAsn1.data, encodeAsn1.dataLen, asn1->x, asn1->len);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(encodeAsn1.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_ENCODE_ENCRYPTED_PRIKEY_BUFF_TC001(char *path, int fileType, int keyType, int hmacId, int symId,
    int saltLen, Hex *pwd, int itCnt, Hex *asn1, int isProvider)
{
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    BSL_Buffer encodeAsn1 = {0};
    BSL_Buffer encodeAsn1Out = {0};
    CRYPT_EAL_PkeyCtx *decodeCtx = NULL;
    CRYPT_Pbkdf2Param param = {0};
    param.pbesId = BSL_CID_PBES2;
    param.pbkdfId = BSL_CID_PBKDF2;
    param.hmacId = hmacId;
    param.symId = symId;
    param.pwd = pwd->x;
    param.pwdLen = pwd->len;
    param.saltLen = saltLen;
    param.itCnt = itCnt;
    CRYPT_EncodeParam paramEx = {CRYPT_DERIVE_PBKDF2, &param};
#ifdef HITLS_CRYPTO_PROVIDER
    if (isProvider) {
        BSL_Buffer pwdBuf = {pwd->x, pwd->len};
        ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, keyType, BSL_FORMAT_UNKNOWN, NULL, path, &pwdBuf,
            &pkeyCtx), CRYPT_SUCCESS);
    } else {
#else
        (void)isProvider;
        (void)keyType;
#endif
        ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, pwd->x, pwd->len, &pkeyCtx),
            CRYPT_SUCCESS);
#ifdef HITLS_CRYPTO_PROVIDER
    }
#endif

    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, &paramEx, BSL_FORMAT_ASN1, fileType, &encodeAsn1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, fileType, &encodeAsn1, pwd->x, pwd->len, &decodeCtx),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(decodeCtx, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encodeAsn1Out),
        CRYPT_SUCCESS);
    ASSERT_COMPARE("asn1 compare.", encodeAsn1Out.data, encodeAsn1Out.dataLen, asn1->x, asn1->len);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(decodeCtx);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(encodeAsn1.data);
    BSL_SAL_FREE(encodeAsn1Out.data);
    TestRandDeInit();
}
/* END_CASE */

static int32_t GetPkcs8EncPkeyCtx(int keyType, int isProvider,
    int hmacId, int symId, Hex *pwd, int saltLen, int itCnt,
    CRYPT_EncodeParam *outParamEx, CRYPT_Pbkdf2Param *outPbkdf2, CRYPT_EAL_PkeyCtx **outPkeyCtx)
{
    outPbkdf2->pbesId = BSL_CID_PBES2;
    outPbkdf2->pbkdfId = BSL_CID_PBKDF2;
    outPbkdf2->hmacId = hmacId;
    outPbkdf2->symId = symId;
    outPbkdf2->pwd = pwd->x;
    outPbkdf2->pwdLen = pwd->len;
    outPbkdf2->saltLen = saltLen;
    outPbkdf2->itCnt = itCnt;
    *outParamEx = (CRYPT_EncodeParam){CRYPT_DERIVE_PBKDF2, outPbkdf2};
    /* create and generate pkey */
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
#ifdef HITLS_CRYPTO_PROVIDER
    if (isProvider) {
        pkeyCtx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, keyType, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default");
    } else {
#else
    (void)isProvider;
#endif
    pkeyCtx = CRYPT_EAL_PkeyNewCtx(keyType);
#ifdef HITLS_CRYPTO_PROVIDER
    }
#endif
    ASSERT_TRUE(pkeyCtx != NULL);

    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {0};
    para.id = CRYPT_PKEY_RSA;
    para.para.rsaPara.e = e;
    para.para.rsaPara.eLen = 3;
    para.para.rsaPara.bits = 2048;
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkeyCtx, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkeyCtx), CRYPT_SUCCESS);

    *outPkeyCtx = pkeyCtx;
    return CRYPT_SUCCESS;
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    return CRYPT_INVALID_ARG;
}

/* BEGIN_CASE */
void SDV_BSL_ASN1_ENCODE_ENCRYPTED_PRIKEY_BUFF_TC002(int fileType, int keyType, int hmacId, int symId,
    int saltLen, Hex *pwd, int itCnt, int mdId, Hex *msg, int isProvider)
{
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);

    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    CRYPT_EAL_PkeyCtx *decodeCtx = NULL;
    BSL_Buffer encPk8 = {0};
    BSL_Buffer reEncPk8 = {0};
    uint8_t *signdata = NULL;
    CRYPT_Pbkdf2Param param = {0};
    CRYPT_EncodeParam paramEx = {0};
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ASSERT_EQ(GetPkcs8EncPkeyCtx(keyType, isProvider, hmacId, symId, pwd, saltLen, itCnt,
        &paramEx, &param, &pkeyCtx), CRYPT_SUCCESS);
    /* encode -> encrypted pkcs8 */
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, &paramEx, BSL_FORMAT_ASN1, fileType, &encPk8), CRYPT_SUCCESS);
    /* decode the encrypted pkcs8 */
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, fileType, &encPk8, pwd->x, pwd->len, &decodeCtx),
        CRYPT_SUCCESS);

    /* sign with decoded key (no expected signature compare) */
    uint32_t signLen = CRYPT_EAL_PkeyGetSignLen(decodeCtx);
    signdata = (uint8_t *)BSL_SAL_Malloc(signLen);
    ASSERT_TRUE(signdata != NULL);
    if (CRYPT_EAL_PkeyGetId(decodeCtx) == CRYPT_PKEY_RSA) {
        int32_t pkcsv15 = mdId;
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(decodeCtx, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15)), 0);
    }
    ASSERT_EQ(CRYPT_EAL_PkeySign(decodeCtx, mdId, msg->x, msg->len, signdata, &signLen), CRYPT_SUCCESS);

    /* encode again -> encrypted pkcs8 */
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(decodeCtx, &paramEx, BSL_FORMAT_ASN1, fileType, &reEncPk8), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_Free(signdata);
    CRYPT_EAL_PkeyFreeCtx(decodeCtx);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(encPk8.data);
    BSL_SAL_FREE(reEncPk8.data);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @brief Reject AEAD and invalid cipher IDs during PKCS#8 encryption.
 * @precon Use a valid RSA key and PBKDF2 parameters.
 * @expect Return the expected error and leave the output empty.
 */
/* BEGIN_CASE */
void SDV_BSL_ASN1_ENCODE_ENCRYPTED_PRIKEY_BUFF_TC003(Hex *pwd)
{
#if !defined(HITLS_CRYPTO_KEY_ENCODE) || !defined(HITLS_CRYPTO_KEY_EPKI) || \
    !defined(HITLS_CRYPTO_RSA_GEN) || !defined(HITLS_CRYPTO_EAL)
    (void)pwd;
    SKIP_TEST();
#else
    const int aead[] = {CRYPT_CIPHER_AES128_GCM, CRYPT_CIPHER_AES256_CCM, CRYPT_CIPHER_CHACHA20_POLY1305};
    CRYPT_EAL_PkeyCtx *key = NULL;
    CRYPT_Pbkdf2Param param = {0};
    CRYPT_EncodeParam enc = {0};
    BSL_Buffer output = {0};
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ASSERT_EQ(GetPkcs8EncPkeyCtx(CRYPT_PKEY_RSA, 0, CRYPT_MAC_HMAC_SHA256, CRYPT_CIPHER_MAX, pwd, 16, 2048,
        &enc, &param, &key), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(key, &enc, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_ENCRYPT, &output), CRYPT_ERR_ALGID);
    ASSERT_TRUE(output.data == NULL && output.dataLen == 0);
    for (size_t i = 0; i < sizeof(aead) / sizeof(aead[0]); i++) {
        if (!CRYPT_EAL_CipherIsValidAlgId(aead[i])) {
            continue;
        }
        param.symId = aead[i];
        ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(key, &enc, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_ENCRYPT, &output),
            CRYPT_ENCODE_NO_SUPPORT_TYPE);
        ASSERT_TRUE(output.data == NULL && output.dataLen == 0);
    }
EXIT:
    BSL_SAL_Free(output.data);
    CRYPT_EAL_PkeyFreeCtx(key);
    TestRandDeInit();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_ENCODE_PRAPSSPRIKEY_BUFF_TC001(char *path, int fileType, int saltLen, int mdId, int mgfId, Hex *asn1)
{
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    BSL_Buffer encodeAsn1 = {0};
    CRYPT_MD_AlgId paramMdId = (CRYPT_MD_AlgId)mdId;
    CRYPT_MD_AlgId paramMgfId = (CRYPT_MD_AlgId)mgfId;
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    BSL_Param pssParam[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &paramMdId, sizeof(paramMdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &paramMgfId, sizeof(paramMgfId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &saltLen, sizeof(saltLen), 0},
        BSL_PARAM_END};
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkeyCtx, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &encodeAsn1), CRYPT_SUCCESS);
    ASSERT_COMPARE("asn1 compare.", encodeAsn1.data, encodeAsn1.dataLen, asn1->x, asn1->len);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(encodeAsn1.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_ENCODE_AND_DECODE_RSAPSS_PUBLICKEY_TC001(int keyLen, int saltLen)
{
    TestMemInit();
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    uint8_t e[] = {1, 0, 1};  // RSA public exponent
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    CRYPT_EAL_PkeyPara para = {0};
    CRYPT_EAL_PkeyCtx *decodedPkey = NULL;
    CRYPT_MD_AlgId mdId = CRYPT_MD_SHA256;
    BSL_Buffer encode = {0};
    // set rsa para
    para.id = CRYPT_PKEY_RSA;
    para.para.rsaPara.e = e;
    para.para.rsaPara.eLen = 3; // public exponent length = 3
    para.para.rsaPara.bits = keyLen;
    // pss param
    BSL_Param pssParam[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &mdId, sizeof(mdId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &saltLen, sizeof(saltLen), 0},
        BSL_PARAM_END};
    // create new pkey ctx
    pkey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    ASSERT_TRUE(pkey != NULL);

    // set para and generate key pair
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(pkey, &para), CRYPT_SUCCESS);
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0), CRYPT_SUCCESS);
    // encode key
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &encode),
        CRYPT_SUCCESS);
    // decode key
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &encode, NULL, 0, &decodedPkey),
        CRYPT_SUCCESS);
    ASSERT_TRUE(decodedPkey != NULL);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
    CRYPT_EAL_PkeyFreeCtx(decodedPkey);
    BSL_SAL_FREE(encode.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_ENCODE_RSAPSS_PUBLICKEY_BUFF_TC002(char *path, Hex *asn1)
{
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    BSL_Buffer encodeAsn1 = {0};
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, CRYPT_PUBKEY_SUBKEY, path, NULL, 0, &pkeyCtx),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &encodeAsn1), CRYPT_SUCCESS);
    ASSERT_COMPARE("asn1 compare.", encodeAsn1.data, encodeAsn1.dataLen, asn1->x, asn1->len);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(encodeAsn1.data);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_BUFF_PROVIDER_TC001(char *formatStr, char *typeStr, char *path, Hex *password)
{
#ifndef HITLS_CRYPTO_PROVIDER
    (void)formatStr;
    (void)typeStr;
    (void)path;
    (void)password;
    SKIP_TEST();
#else
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    uint8_t *data = NULL;
    uint32_t dataLen = 0;
    ASSERT_EQ(BSL_SAL_ReadFile(path, &data, &dataLen), BSL_SUCCESS);
    BSL_Buffer encode = {data, dataLen};
    BSL_Buffer pass = {password->x, password->len};
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, NULL, NULL, &encode,
        &pass, &pkeyCtx), CRYPT_SUCCESS);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    pkeyCtx = NULL;
    encode.data = data;
    encode.dataLen = dataLen;
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, formatStr, typeStr, &encode, &pass,
        &pkeyCtx), 0);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    pkeyCtx = NULL;
#ifdef HITLS_CRYPTO_PROVIDER
    CRYPT_EAL_Cleanup(9); // 9 denotes to deinit CRYPT_EAL_INIT_CPU and CRYPT_EAL_INIT_PROVIDER
    encode.data = data;
    encode.dataLen = dataLen;
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, formatStr, typeStr, &encode, &pass,
        &pkeyCtx), CRYPT_SUCCESS);
#endif
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(data);
#endif
}
/* END_CASE */

/**
 * @test SDV_BSL_ASN1_PARSE_BUFF_PROVIDER_TC002
 * title 1. Test the decode provider and key provider are not same
 *       2. Test the JSON2Key
 *
 */
/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_BUFF_PROVIDER_TC002(char *providerPath, char *providerName, int cmd, char *attrName,
    char *formatStr, char *typeStr, char *path)
{
#ifndef HITLS_CRYPTO_PROVIDER
    (void)providerPath;
    (void)providerName;
    (void)cmd;
    (void)attrName;
    (void)formatStr;
    (void)typeStr;
    (void)path;
    SKIP_TEST();
#else
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    CRYPT_EAL_LibCtx *libCtx = CRYPT_EAL_LibCtxNew();
    ASSERT_TRUE(libCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_ProviderSetLoadPath(libCtx, providerPath), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_ProviderLoad(libCtx, BSL_SAL_LIB_FMT_OFF, "default", NULL, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_ProviderLoad(libCtx, cmd, providerName, NULL, NULL), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(libCtx, attrName, BSL_CID_UNKNOWN, formatStr, typeStr, path,
        NULL, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    CRYPT_EAL_LibCtxFree(libCtx);
#endif
}
/* END_CASE */

/**
 * @test SDV_BSL_ASN1_PARSE_BUFF_STUB_TC001
 * title 1. Test the decode provider with stub malloc fail
 */
/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_BUFF_STUB_TC001(char *formatStr, char *typeStr, char *path, Hex *password)
{
#ifndef HITLS_CRYPTO_PROVIDER
    (void)formatStr;
    (void)typeStr;
    (void)path;
    (void)password;
    SKIP_TEST();
#else
    int32_t ret;
    BSL_Buffer pass = {password->x, password->len};
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    uint32_t totalMallocCount = 0;
    BSL_Buffer encode = {0};

    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    ASSERT_EQ(BSL_SAL_ReadFile(path, &encode.data, &encode.dataLen), BSL_SUCCESS);

    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);

    /* Phase 1: Probe - count malloc calls during successful execution */
    STUB_EnableMallocFail(false);
    STUB_ResetMallocCount();
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, formatStr, typeStr, &encode,
        &pass, &pkeyCtx), CRYPT_SUCCESS);
    totalMallocCount = STUB_GetMallocCallCount();
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    pkeyCtx = NULL;

    /* Phase 2: Test - iteratively fail each malloc */
    STUB_EnableMallocFail(true);
    for (uint32_t i = 0; i < totalMallocCount; i++) {
        STUB_ResetMallocCount();
        STUB_SetMallocFailIndex(i);
        ret = CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, formatStr, typeStr, &encode,
            &pass, &pkeyCtx);
        if (ret == CRYPT_SUCCESS) {
            CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
            pkeyCtx = NULL;
        }
    }
EXIT:
    /* Always disarm fault injection, including on assertion failure. */
    STUB_EnableMallocFail(false);
    STUB_RESTORE(BSL_SAL_Malloc);
    BSL_SAL_FREE(encode.data);
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    #endif
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_PROVIDER_DECODE_FILE_KEY_STUB_TC001
 * @title Reject a key file that contains a different algorithm than requested
 * @precon None
 * @brief
 *    1. Decode a key file with provider, expect success
 *    2. Decode with a mismatched algorithm and expect CRYPT_EAL_ERR_ALGID.
 *    3. Retry the same file with the correct algorithm.
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_PROVIDER_DECODE_FILE_KEY_STUB_TC001(char *path, char *formatStr, char *typeStr, int expectedAlgId)
{
#ifndef HITLS_CRYPTO_PROVIDER
    (void)path;
    (void)formatStr;
    (void)typeStr;
    (void)expectedAlgId;
    SKIP_TEST();
#else
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    CRYPT_EAL_PkeyCtx *pkeyCtx2 = NULL;

    /* Step 1: Normal decode without stub, expect success */
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, BSL_CID_UNKNOWN, formatStr, typeStr, path,
        NULL, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(pkeyCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(pkeyCtx), expectedAlgId);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    pkeyCtx = NULL;

    /* A valid but mismatched algorithm isolates the key type check. */
    int32_t otherAlgId = expectedAlgId == CRYPT_PKEY_RSA ? CRYPT_PKEY_ECDSA : CRYPT_PKEY_RSA;
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, otherAlgId, formatStr, typeStr, path,
        NULL, &pkeyCtx2), CRYPT_EAL_ERR_ALGID);
    ASSERT_TRUE(pkeyCtx2 == NULL);

    ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, expectedAlgId, formatStr, typeStr, path,
        NULL, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(pkeyCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(pkeyCtx), expectedAlgId);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx2);
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_PROVIDER_DECODE_FILE_KEY_STUB_TC002
 * @title Decode a key file with its matching algorithm
 * @precon None
 * @brief
 *    1. Request the algorithm used in the fixture file.
 *    2. Check the algorithm of the returned key.
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_PROVIDER_DECODE_FILE_KEY_STUB_TC002(char *path, char *formatStr, char *typeStr, int pkeyAlgId)
{
#ifndef HITLS_CRYPTO_PROVIDER
    (void)path;
    (void)formatStr;
    (void)typeStr;
    (void)pkeyAlgId;
    SKIP_TEST();
#else
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    ASSERT_EQ(CRYPT_EAL_ProviderDecodeFileKey(NULL, NULL, pkeyAlgId, formatStr, typeStr, path,
        NULL, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(pkeyCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(pkeyCtx), pkeyAlgId);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_DECODE_DSAKEY_BUFF_TC001(char *path, int fileType, Hex *asn1)
{
#if defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_CRYPTO_DSA)
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    BSL_Buffer encodeAsn1 = {0};
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &encodeAsn1), CRYPT_SUCCESS);
    ASSERT_COMPARE("asn1 compare.", encodeAsn1.data, encodeAsn1.dataLen, asn1->x, asn1->len);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(encodeAsn1.data);
#else
    (void)path;
    (void)fileType;
    (void)asn1;
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_DECODE_DSAKEY_BUFF_TC002(char *path, int fileType)
{
#if defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_CRYPTO_DSA)
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
    STUB_EnableMallocFail(false);
    STUB_ResetMallocCount();
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    uint32_t totalMallocCount = STUB_GetMallocCallCount();
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    pkeyCtx = NULL;

    STUB_EnableMallocFail(true);
    for (uint32_t i = 0; i < totalMallocCount; i++) {
        STUB_ResetMallocCount();
        STUB_SetMallocFailIndex(i);
        CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx);
        CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
        pkeyCtx = NULL;
    }
EXIT:
    STUB_EnableMallocFail(false);
    STUB_RESTORE(BSL_SAL_Malloc);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
#else
    (void)path;
    (void)fileType;
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_DECODE_DSAKEY_BUFF_TC003(char *path, int fileType)
{
#if defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_CRYPTO_DSA)
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    BSL_Buffer encodeAsn1 = {0};
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
    STUB_EnableMallocFail(false);
    STUB_ResetMallocCount();
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &encodeAsn1), CRYPT_SUCCESS);
    uint32_t totalMallocCount = STUB_GetMallocCallCount();
    BSL_SAL_FREE(encodeAsn1.data);
    encodeAsn1.data = NULL;
    encodeAsn1.dataLen = 0;

    STUB_EnableMallocFail(true);
    for (uint32_t i = 0; i < totalMallocCount; i++) {
        STUB_ResetMallocCount();
        STUB_SetMallocFailIndex(i);
        ASSERT_NE(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &encodeAsn1), CRYPT_SUCCESS);
    }
EXIT:
    STUB_EnableMallocFail(false);
    STUB_RESTORE(BSL_SAL_Malloc);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(encodeAsn1.data);
    encodeAsn1.data = NULL;
    encodeAsn1.dataLen = 0;
#else
    (void)path;
    (void)fileType;
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_DECODE_DHKEY_BUFF_TC001(char *path, int fileType, Hex *asn1)
{
#if defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_CRYPTO_DH)
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    BSL_Buffer encodeAsn1 = {0};
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &encodeAsn1), CRYPT_SUCCESS);
    ASSERT_COMPARE("asn1 compare.", encodeAsn1.data, encodeAsn1.dataLen, asn1->x, asn1->len);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(encodeAsn1.data);
#else
    (void)path;
    (void)fileType;
    (void)asn1;
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_DECODE_DHKEY_BUFF_TC002(char *path, int fileType)
{
#if defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_CRYPTO_DH)
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
    STUB_EnableMallocFail(false);
    STUB_ResetMallocCount();
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    uint32_t totalMallocCount = STUB_GetMallocCallCount();
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    pkeyCtx = NULL;

    STUB_EnableMallocFail(true);
    for (uint32_t i = 0; i < totalMallocCount; i++) {
        STUB_ResetMallocCount();
        STUB_SetMallocFailIndex(i);
        CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx);
        CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
        pkeyCtx = NULL;
    }
EXIT:
    STUB_EnableMallocFail(false);
    STUB_RESTORE(BSL_SAL_Malloc);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
#else
    (void)path;
    (void)fileType;
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_DECODE_DHKEY_BUFF_TC003(char *path, int fileType)
{
#if defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_CRYPTO_DH)
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    BSL_Buffer encodeAsn1 = {0};
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    STUB_REPLACE(BSL_SAL_Malloc, STUB_BSL_SAL_Malloc);
    STUB_EnableMallocFail(false);
    STUB_ResetMallocCount();
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &encodeAsn1), CRYPT_SUCCESS);
    uint32_t totalMallocCount = STUB_GetMallocCallCount();
    BSL_SAL_FREE(encodeAsn1.data);
    encodeAsn1.data = NULL;
    encodeAsn1.dataLen = 0;

    STUB_EnableMallocFail(true);
    for (uint32_t i = 0; i < totalMallocCount; i++) {
        STUB_ResetMallocCount();
        STUB_SetMallocFailIndex(i);
        ASSERT_NE(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &encodeAsn1), CRYPT_SUCCESS);
    }
EXIT:
    STUB_EnableMallocFail(false);
    STUB_RESTORE(BSL_SAL_Malloc);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(encodeAsn1.data);
    encodeAsn1.data = NULL;
    encodeAsn1.dataLen = 0;
#else
    (void)path;
    (void)fileType;
    SKIP_TEST();
#endif
}
/* END_CASE */

#if defined(HITLS_CRYPTO_PROVIDER) && (defined(HITLS_CRYPTO_DSA) || defined(HITLS_CRYPTO_DH))
static int32_t CompareDsaDhPrvKey(CRYPT_EAL_PkeyCtx *pkey1, CRYPT_EAL_PkeyCtx *pkey2, uint32_t keyLen)
{
    uint8_t *prv1 = NULL;
    uint8_t *prv2 = NULL;
    CRYPT_EAL_PkeyPrv prvKey1 = {0};
    CRYPT_EAL_PkeyPrv prvKey2 = {0};
    int32_t pkeyId;
    int32_t ret = CRYPT_INVALID_KEY;

    prv1 = BSL_SAL_Malloc(keyLen);
    prv2 = BSL_SAL_Malloc(keyLen);
    ASSERT_TRUE(prv1 != NULL);
    ASSERT_TRUE(prv2 != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(pkey1), CRYPT_EAL_PkeyGetId(pkey2));
    pkeyId = CRYPT_EAL_PkeyGetId(pkey1);
    if (pkeyId == CRYPT_PKEY_DSA) {
        prvKey1.id = CRYPT_PKEY_DSA;
        prvKey1.key.dsaPrv.data = prv1;
        prvKey1.key.dsaPrv.len = keyLen;
        prvKey2.id = CRYPT_PKEY_DSA;
        prvKey2.key.dsaPrv.data = prv2;
        prvKey2.key.dsaPrv.len = keyLen;
        ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey1, &prvKey1), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey2, &prvKey2), CRYPT_SUCCESS);
        ASSERT_EQ(prvKey1.key.dsaPrv.len, prvKey2.key.dsaPrv.len);
        ASSERT_COMPARE("dsa private key compare.", prvKey1.key.dsaPrv.data, prvKey1.key.dsaPrv.len,
            prvKey2.key.dsaPrv.data, prvKey2.key.dsaPrv.len);
    } else if (pkeyId == CRYPT_PKEY_DH) {
        prvKey1.id = CRYPT_PKEY_DH;
        prvKey1.key.dhPrv.data = prv1;
        prvKey1.key.dhPrv.len = keyLen;
        prvKey2.id = CRYPT_PKEY_DH;
        prvKey2.key.dhPrv.data = prv2;
        prvKey2.key.dhPrv.len = keyLen;
        ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey1, &prvKey1), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey2, &prvKey2), CRYPT_SUCCESS);
        ASSERT_EQ(prvKey1.key.dhPrv.len, prvKey2.key.dhPrv.len);
        ASSERT_COMPARE("dh private key compare.", prvKey1.key.dhPrv.data, prvKey1.key.dhPrv.len,
            prvKey2.key.dhPrv.data, prvKey2.key.dhPrv.len);
    } else {
        ASSERT_TRUE(false);
    }
    ret = CRYPT_SUCCESS;

EXIT:
    BSL_SAL_FREE(prv1);
    BSL_SAL_FREE(prv2);
    return ret;
}
#endif

/* BEGIN_CASE */
void SDV_BSL_ASN1_DECODE_DSAKEY_BUFF_CMP(char *path, int fileType, Hex *asn1)
{
#if defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_CRYPTO_DSA)
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    CRYPT_EAL_PkeyCtx *pkeyAsn1Ctx = NULL;
    BSL_Buffer encodeAsn1 = {asn1->x, asn1->len};
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, fileType, &encodeAsn1, NULL, 0, &pkeyAsn1Ctx), CRYPT_SUCCESS);
    if (fileType != CRYPT_PRIKEY_PKCS8_UNENCRYPT) {
        ASSERT_EQ(CRYPT_EAL_PkeyCmp(pkeyCtx, pkeyAsn1Ctx), CRYPT_SUCCESS);
    } else {
        ASSERT_EQ(CompareDsaDhPrvKey(pkeyCtx, pkeyAsn1Ctx, asn1->len), CRYPT_SUCCESS);
    }
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    CRYPT_EAL_PkeyFreeCtx(pkeyAsn1Ctx);
#else
    (void)path;
    (void)fileType;
    (void)asn1;
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_DECODE_DHKEY_BUFF_CMP(char *path, int fileType, Hex *asn1)
{
#if defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_CRYPTO_DH)
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    CRYPT_EAL_PkeyCtx *pkeyAsn1Ctx = NULL;
    BSL_Buffer encodeAsn1 = {asn1->x, asn1->len};
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, fileType, &encodeAsn1, NULL, 0, &pkeyAsn1Ctx), CRYPT_SUCCESS);
    if (fileType != CRYPT_PRIKEY_PKCS8_UNENCRYPT) {
        ASSERT_EQ(CRYPT_EAL_PkeyCmp(pkeyCtx, pkeyAsn1Ctx), CRYPT_SUCCESS);
    } else {
        ASSERT_EQ(CompareDsaDhPrvKey(pkeyCtx, pkeyAsn1Ctx, asn1->len), CRYPT_SUCCESS);
    }
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    CRYPT_EAL_PkeyFreeCtx(pkeyAsn1Ctx);
#else
    (void)path;
    (void)fileType;
    (void)asn1;
    SKIP_TEST();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_DECODE_DSAKEY_BUFF_TC004()
{
#if defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_CRYPTO_DSA) && defined(HITLS_CRYPTO_DH)
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);

    CRYPT_EAL_PkeyCtx *dsakey = NULL;
    CRYPT_EAL_PkeyCtx *dhkey = NULL;
    CRYPT_EAL_PkeyCtx *get_dsakey = NULL;
    CRYPT_EAL_PkeyCtx *get_dhkey = NULL;
    BSL_Buffer encDSAAsn1 = {0};
    BSL_Buffer encDHAsn1 = {0};

    // DSA
    dsakey = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_DSA, 0, NULL);
    ASSERT_NE(dsakey, NULL);
    int32_t algId = CRYPT_MD_SHA256;
    uint32_t L = 2048;
    uint32_t N = 256;
    uint32_t seedLen = 256;
    int32_t index = 0;
    BSL_Param params[6] = {
        {CRYPT_PARAM_DSA_ALGID, BSL_PARAM_TYPE_INT32, &algId, sizeof(int32_t), 0},
        {CRYPT_PARAM_DSA_PBITS, BSL_PARAM_TYPE_UINT32, &L, sizeof(uint32_t), 0},
        {CRYPT_PARAM_DSA_QBITS, BSL_PARAM_TYPE_UINT32, &N, sizeof(uint32_t), 0},
        {CRYPT_PARAM_DSA_SEEDLEN, BSL_PARAM_TYPE_UINT32, &seedLen, sizeof(uint32_t), 0},
        {CRYPT_PARAM_DSA_GINDEX, BSL_PARAM_TYPE_INT32, &index, sizeof(int32_t), 0},
        BSL_PARAM_END
    };
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(dsakey, CRYPT_CTRL_GEN_PARA, params, 0), CRYPT_SUCCESS);
    uint32_t genFlag = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(dsakey, CRYPT_CTRL_SET_GEN_FLAG, &genFlag, sizeof(genFlag)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(dsakey), 0);

    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(dsakey, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encDSAAsn1), CRYPT_SUCCESS);
    BSL_SAL_FREE(encDSAAsn1.data);
    encDSAAsn1.dataLen = 0;
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(dsakey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &encDSAAsn1), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_UNKNOWN, CRYPT_PUBKEY_SUBKEY, &encDSAAsn1, NULL, 0, &get_dsakey) , CRYPT_SUCCESS);
    // DH
    dhkey = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_DH, 0, NULL);
    ASSERT_NE(dhkey, NULL);
    ASSERT_TRUE(CRYPT_EAL_PkeySetParaById(dhkey, CRYPT_DH_RFC7919_2048) == CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(dhkey), 0);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(dhkey, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encDHAsn1), CRYPT_SUCCESS);
    BSL_SAL_FREE(encDHAsn1.data);
    encDHAsn1.dataLen = 0;
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(dhkey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &encDHAsn1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_UNKNOWN, CRYPT_PUBKEY_SUBKEY, &encDHAsn1, NULL, 0, &get_dhkey) , CRYPT_SUCCESS);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(dsakey);
    CRYPT_EAL_PkeyFreeCtx(dhkey);
    CRYPT_EAL_PkeyFreeCtx(get_dsakey);
    CRYPT_EAL_PkeyFreeCtx(get_dhkey);
    BSL_SAL_FREE(encDSAAsn1.data);
    BSL_SAL_FREE(encDHAsn1.data);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
@test SDV_PKCS8_ENCODE_DHKEY_DSAKEY_TC001
@title DH, DSA key encoding
@step
1.openHiTLS calls CRYPT_EAL_EncodeBuffKey interface to encode the key in pem format
2.openHiTLS calls CRYPT_EAL_EncodeBuffKey interface to encode the key in asn1 format
@expect
Both success
*/
/* BEGIN_CASE */
void SDV_PKCS8_ENCODE_DHKEY_DSAKEY_TC001(char *path, int fileType, Hex *asn1)
{
#if defined(HITLS_CRYPTO_PROVIDER) && (defined(HITLS_CRYPTO_DSA) && defined(HITLS_CRYPTO_DH))
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    BSL_Buffer encodeAsn1 = {0};
    BSL_Buffer encodePem = {0};
    BSL_Buffer pem = {0};
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &encodeAsn1), CRYPT_SUCCESS);
    ASSERT_COMPARE("asn1 compare.", encodeAsn1.data, encodeAsn1.dataLen, asn1->x, asn1->len);

    ASSERT_EQ(BSL_SAL_ReadFile(path, &pem.data, &pem.dataLen), 0);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_PEM, fileType, &encodePem), CRYPT_SUCCESS);
    ASSERT_COMPARE("asn1 compare.", encodePem.data, encodePem.dataLen, pem.data, pem.dataLen);
EXIT:
    BSL_SAL_FREE(pem.data);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(encodePem.data);
    BSL_SAL_FREE(encodeAsn1.data);
#else
    (void)path;
    (void)fileType;
    (void)asn1;
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
@test SDV_PKCS8_DECODE_DHKEY_DSAKEY_TC001
@title DH, DSA key decoding
@step
1.openHiTLS calls CRYPT_EAL_DecodeFileKey interface to decode the key in pem format,
    comparing if the decrypted key is consistent with the original key
2.openHiTLS calls CRYPT_EAL_DecodeBuffKey interface to decode the key in asn1 format,
    comparing if the decrypted key is consistent with the original key
@expect
Both success
*/
/* BEGIN_CASE */
void SDV_PKCS8_DECODE_DHKEY_DSAKEY_TC001(char *path, int fileType,  Hex *asn1)
{
#if defined(HITLS_CRYPTO_PROVIDER) && (defined(HITLS_CRYPTO_DSA) && defined(HITLS_CRYPTO_DH))
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyBypem = NULL;
    CRYPT_EAL_PkeyCtx *pkeyByAsn1 = NULL;
    BSL_Buffer decodeAsn1 = {0};
    decodeAsn1.data = BSL_SAL_Malloc(asn1->len);
    decodeAsn1.dataLen = asn1->len;
    memcpy(decodeAsn1.data, asn1->x, asn1->len);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyBypem), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, fileType, &decodeAsn1, NULL, 0, &pkeyByAsn1), CRYPT_SUCCESS);
    if (fileType != CRYPT_PRIKEY_PKCS8_UNENCRYPT) {
        ASSERT_EQ(CRYPT_EAL_PkeyCmp(pkeyBypem, pkeyByAsn1), 0);
    } else {
        ASSERT_EQ(CompareDsaDhPrvKey(pkeyBypem, pkeyByAsn1, asn1->len), CRYPT_SUCCESS);
    }

EXIT:
    BSL_SAL_FREE(decodeAsn1.data);
    CRYPT_EAL_PkeyFreeCtx(pkeyBypem);
    CRYPT_EAL_PkeyFreeCtx(pkeyByAsn1);
#else
    (void)path;
    (void)fileType;
    (void)asn1;
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
@test SDV_PKCS8_ENCDEC_DHKEY_DSAKEY_TC001
@title DH, DSA key decoding then encoding
@step
1.openHiTLS calls CRYPT_EAL_DecodeFileKey interface to decode pem file
2.openHiTLS calls CRYPT_EAL_DecodeBuffKey interface to decode asn1 data
3.Call CRYPT_EAL_EncodeBuffKey to encode the decoded key in pem format
4.Call CRYPT_EAL_EncodeBuffKey to encode the decoded key in asn1 format
5.openHiTLS calls CRYPT_EAL_DecodeFileKey interface to decode re-encoded pem
6.openHiTLS calls CRYPT_EAL_DecodeBuffKey interface to decode re-encoded asn1
7.Compare the decrypted key to see if it's consistent with the given key
@expect
1.Decoding succeeds
2.Decoding succeeds, consistent with key decoded from pem
3.Encoding succeeds, consistent with original pem file content
4.Encoding succeeds, consistent with original asn1 content
5.Decoding succeeds
6.Decoding succeeds
7.Keys are identical
*/
/* BEGIN_CASE */
void SDV_PKCS8_ENCDEC_DHKEY_DSAKEY_TC001(char *path, int fileType,  Hex *asn1)
{
#if defined(HITLS_CRYPTO_PROVIDER) && (defined(HITLS_CRYPTO_DSA) && defined(HITLS_CRYPTO_DH))
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyBypem = NULL;
    CRYPT_EAL_PkeyCtx *pkeyByAsn1 = NULL;
    BSL_Buffer decodeAsn1 = {0};
    BSL_Buffer encodeAsn1 = {0};
    BSL_Buffer encodePem = {0};
    BSL_Buffer pem = {0};
    decodeAsn1.data = BSL_SAL_Malloc(asn1->len);
    decodeAsn1.dataLen = asn1->len;
    memcpy(decodeAsn1.data, asn1->x, asn1->len);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyBypem), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, fileType, &decodeAsn1, NULL, 0, &pkeyByAsn1), CRYPT_SUCCESS);

    if (fileType != CRYPT_PRIKEY_PKCS8_UNENCRYPT) {
        ASSERT_EQ(CRYPT_EAL_PkeyCmp(pkeyBypem, pkeyByAsn1), 0);
    } else {
        ASSERT_EQ(CompareDsaDhPrvKey(pkeyBypem, pkeyByAsn1, asn1->len), CRYPT_SUCCESS);
    }

    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyBypem, NULL, BSL_FORMAT_ASN1, fileType, &encodeAsn1), CRYPT_SUCCESS);
    ASSERT_COMPARE("asn1 compare.", encodeAsn1.data, encodeAsn1.dataLen, asn1->x, asn1->len);

    ASSERT_EQ(BSL_SAL_ReadFile(path, &pem.data, &pem.dataLen), 0);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyByAsn1, NULL, BSL_FORMAT_PEM, fileType, &encodePem), CRYPT_SUCCESS);
    ASSERT_COMPARE("asn1 compare.", encodePem.data, encodePem.dataLen, pem.data, pem.dataLen);

    CRYPT_EAL_PkeyCtx *decpkeyBypem = NULL;
    CRYPT_EAL_PkeyCtx *decpkeyByAsn1 = NULL;
    BSL_Buffer decodeAsn1_2 = {0};
    decodeAsn1_2.data = BSL_SAL_Malloc(encodeAsn1.dataLen);
    decodeAsn1_2.dataLen = encodeAsn1.dataLen;
    memcpy(decodeAsn1_2.data, encodeAsn1.data, encodeAsn1.dataLen);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &decpkeyBypem), CRYPT_SUCCESS);
    ASSERT_EQ(
        CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, fileType, &decodeAsn1_2, NULL, 0, &decpkeyByAsn1), CRYPT_SUCCESS);

    if (fileType != CRYPT_PRIKEY_PKCS8_UNENCRYPT) {
        ASSERT_EQ(CRYPT_EAL_PkeyCmp(decpkeyBypem, decpkeyByAsn1), 0);
        ASSERT_EQ(CRYPT_EAL_PkeyCmp(decpkeyBypem, pkeyBypem), 0);
        ASSERT_EQ(CRYPT_EAL_PkeyCmp(pkeyByAsn1, decpkeyByAsn1), 0);
    } else {
        ASSERT_EQ(CompareDsaDhPrvKey(decpkeyBypem, decpkeyByAsn1, encodeAsn1.dataLen), CRYPT_SUCCESS);
        ASSERT_EQ(CompareDsaDhPrvKey(decpkeyBypem, pkeyBypem, encodeAsn1.dataLen), CRYPT_SUCCESS);
        ASSERT_EQ(CompareDsaDhPrvKey(pkeyByAsn1, decpkeyByAsn1, encodeAsn1.dataLen), CRYPT_SUCCESS);
    }
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyBypem);
    CRYPT_EAL_PkeyFreeCtx(pkeyByAsn1);
    CRYPT_EAL_PkeyFreeCtx(decpkeyBypem);
    CRYPT_EAL_PkeyFreeCtx(decpkeyByAsn1);
    BSL_SAL_FREE(decodeAsn1.data);
    BSL_SAL_FREE(decodeAsn1_2.data);
    BSL_SAL_FREE(encodePem.data);
    BSL_SAL_FREE(encodeAsn1.data);
    BSL_SAL_FREE(pem.data);
#else
    (void)path;
    (void)fileType;
    (void)asn1;
    SKIP_TEST();
#endif
}
/* END_CASE */

#if defined(HITLS_CRYPTO_PROVIDER) && (defined(HITLS_CRYPTO_DSA) && defined(HITLS_CRYPTO_DH))
static void Set_DSA_Pub(CRYPT_EAL_PkeyPub *pub, uint8_t *key, uint32_t keyLen)
{
    pub->id = CRYPT_PKEY_DSA;
    pub->key.dsaPub.data = key;
    pub->key.dsaPub.len = keyLen;
}

static void Set_DSA_Prv(CRYPT_EAL_PkeyPrv *prv, uint8_t *key, uint32_t keyLen)
{
    prv->id = CRYPT_PKEY_DSA;
    prv->key.dsaPrv.data = key;
    prv->key.dsaPrv.len = keyLen;
}

static void Set_DH_Prv(CRYPT_EAL_PkeyPrv *prv, uint8_t *key, uint32_t keyLen)
{
    prv->id = CRYPT_PKEY_DH;
    prv->key.dhPrv.data = key;
    prv->key.dhPrv.len = keyLen;
}

static void Set_DH_Pub(CRYPT_EAL_PkeyPub *pub, uint8_t *key, uint32_t keyLen)
{
    pub->id = CRYPT_PKEY_DH;
    pub->key.dhPub.data = key;
    pub->key.dhPub.len = keyLen;
}
#endif

/*
@test SDV_PKCS8_ERROR_ENCDEC_TC001
@title Encoding abnormal keys
@step
1.Generate a dh key and tamper with the dh key
2.Call CRYPT_EAL_EncodeBuffKey to encode the key
@expect
1.Key generation succeeds
2.Decoding succeeds
*/
/* BEGIN_CASE */
void SDV_PKCS8_ERROR_ENCDEC_TC001()
{
#if defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_CRYPTO_DSA) && defined(HITLS_CRYPTO_DH) && \
    defined(HITLS_CRYPTO_DSA_GEN_PARA)
    CRYPT_EAL_PkeyCtx *dsakey = NULL;
    CRYPT_EAL_PkeyCtx *dhkey = NULL;
    BSL_Buffer encDSAAsn1 = {0};
    BSL_Buffer encDHAsn1 = {0};

    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);

    dsakey = CRYPT_EAL_ProviderPkeyNewCtx(NULL, BSL_CID_DSA, 0, NULL);
    ASSERT_NE(dsakey, NULL);
    int32_t algId = CRYPT_MD_SHA256;
    uint32_t L = 2048;
    uint32_t N = 256;
    uint32_t seedLen = 256;
    int32_t index = 0;
    BSL_Param params[6] = {
        {CRYPT_PARAM_DSA_ALGID, BSL_PARAM_TYPE_INT32, &algId, sizeof(int32_t), 0},
        {CRYPT_PARAM_DSA_PBITS, BSL_PARAM_TYPE_UINT32, &L, sizeof(uint32_t), 0},
        {CRYPT_PARAM_DSA_QBITS, BSL_PARAM_TYPE_UINT32, &N, sizeof(uint32_t), 0},
        {CRYPT_PARAM_DSA_SEEDLEN, BSL_PARAM_TYPE_UINT32, &seedLen, sizeof(uint32_t), 0},
        {CRYPT_PARAM_DSA_GINDEX, BSL_PARAM_TYPE_INT32, &index, sizeof(int32_t), 0},
        BSL_PARAM_END
    };
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(dsakey, CRYPT_CTRL_GEN_PARA, params, 0), CRYPT_SUCCESS);
    uint32_t genFlag = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(dsakey, CRYPT_CTRL_SET_GEN_FLAG, &genFlag, sizeof(genFlag)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(dsakey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(dsakey, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encDSAAsn1),
                CRYPT_SUCCESS);
    BSL_SAL_FREE(encDSAAsn1.data);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(dsakey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &encDSAAsn1), CRYPT_SUCCESS);

    uint8_t pubKey[1030];
    uint32_t pubKeyLen = sizeof(pubKey);
    uint8_t prvKey[1030];
    uint32_t prvKeyLen = sizeof(prvKey);
    uint8_t wrong[1030] = {1};
    CRYPT_EAL_PkeyPub pub = {0};
    CRYPT_EAL_PkeyPrv prv = {0};
    Set_DSA_Pub(&pub, pubKey, pubKeyLen);
    Set_DSA_Prv(&prv, prvKey, prvKeyLen);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPub(dsakey, &pub) == CRYPT_SUCCESS);
    pub.key.dsaPub.data = wrong;

    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(dsakey, &pub) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyPairCheck(dsakey, dsakey) == CRYPT_DSA_PAIRWISE_CHECK_FAIL);

    BSL_SAL_FREE(encDSAAsn1.data);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(dsakey, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encDSAAsn1),
                CRYPT_SUCCESS);
    BSL_SAL_FREE(encDSAAsn1.data);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(dsakey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &encDSAAsn1), CRYPT_SUCCESS);

    // DH
    dhkey = CRYPT_EAL_ProviderPkeyNewCtx(NULL, BSL_CID_DH, 0, NULL);
    ASSERT_NE(dhkey, NULL);
    ASSERT_TRUE(CRYPT_EAL_PkeySetParaById(dhkey, CRYPT_DH_RFC3526_2048) == CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(dhkey), 0);

    ASSERT_EQ(
        CRYPT_EAL_EncodeBuffKey(dhkey, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encDHAsn1), CRYPT_SUCCESS);
    BSL_SAL_FREE(encDHAsn1.data);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(dhkey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &encDHAsn1), CRYPT_SUCCESS);

    Set_DH_Pub(&pub, pubKey, pubKeyLen);
    Set_DH_Prv(&prv, prvKey, prvKeyLen);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPub(dhkey, &pub) == CRYPT_SUCCESS);
    pub.key.dhPub.data = wrong;
    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(dhkey, &pub) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyPairCheck(dhkey, dhkey) == CRYPT_DH_PAIRWISE_CHECK_FAIL);

    BSL_SAL_FREE(encDHAsn1.data);
    ASSERT_EQ(
        CRYPT_EAL_EncodeBuffKey(dhkey, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encDHAsn1), CRYPT_SUCCESS);
    BSL_SAL_FREE(encDHAsn1.data);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(dhkey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &encDHAsn1), CRYPT_SUCCESS);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(dsakey);
    CRYPT_EAL_PkeyFreeCtx(dhkey);
    BSL_SAL_FREE(encDSAAsn1.data);
    BSL_SAL_FREE(encDHAsn1.data);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
@test SDV_PKCS8_ERROR_ENCDEC_TC002
@title Decoding abnormal encoded data
@step
1.openHiTLS calls CRYPT_EAL_DecodeFileKey interface to decode abnormal data
@expect
1.Decoding fails
*/
/* BEGIN_CASE */
void SDV_PKCS8_ERROR_ENCDEC_TC002(char *path, int fileType,  Hex *asn1)
{
#if defined(HITLS_CRYPTO_PROVIDER) && (defined(HITLS_CRYPTO_DSA) && defined(HITLS_CRYPTO_DH))
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyBypem = NULL;
    CRYPT_EAL_PkeyCtx *pkeyByAsn1 = NULL;
    BSL_Buffer decodeAsn1 = {0};
    decodeAsn1.data = BSL_SAL_Malloc(asn1->len);
    decodeAsn1.dataLen = asn1->len;
    memcpy(decodeAsn1.data, asn1->x, asn1->len);
    ASSERT_NE(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyBypem), CRYPT_SUCCESS);
    ASSERT_NE(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, fileType, &decodeAsn1, NULL, 0, &pkeyByAsn1), CRYPT_SUCCESS);
EXIT:
    BSL_SAL_FREE(decodeAsn1.data);
    CRYPT_EAL_PkeyFreeCtx(pkeyBypem);
    CRYPT_EAL_PkeyFreeCtx(pkeyByAsn1);
#else
    (void)path;
    (void)fileType;
    (void)asn1;
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
@test SDV_PKCS8_ERROR_ENCDEC_TC003
@title Decoding empty pem and asn1
@step
1.openHiTLS calls CRYPT_EAL_DecodeFileKey interface to decode empty pem and asn1 data
@expect
1.Decoding fails
*/
/* BEGIN_CASE */
void SDV_PKCS8_ERROR_ENCDEC_TC003(char *path, int fileType,  Hex *asn1)
{
#if defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_CRYPTO_DSA)
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyBypem = NULL;
    CRYPT_EAL_PkeyCtx *pkeyByAsn1 = NULL;
    BSL_Buffer decodeAsn1 = {0};
    decodeAsn1.data = BSL_SAL_Malloc(asn1->len);
    decodeAsn1.dataLen = asn1->len;
    memcpy(decodeAsn1.data, asn1->x, asn1->len);
    ASSERT_NE(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, NULL, 0, &pkeyBypem), CRYPT_SUCCESS);
    ASSERT_NE(
        CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, "eeeeeeee\a.pem", NULL, 0, &pkeyBypem), CRYPT_SUCCESS);
    ASSERT_NE(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, fileType, &decodeAsn1, NULL, 0, &pkeyByAsn1), CRYPT_SUCCESS);
EXIT:
    BSL_SAL_FREE(decodeAsn1.data);
    CRYPT_EAL_PkeyFreeCtx(pkeyBypem);
    CRYPT_EAL_PkeyFreeCtx(pkeyByAsn1);
#else
    (void)path;
    (void)fileType;
    (void)asn1;
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
@test SDV_CRYPT_ED25519_PKCS8_INNER_OCTET_LEN_TC001
@title Reject malformed RFC8410 PKCS#8 with mismatched inner OCTET STRING length
@step
1. Decode a well-formed Ed25519 PKCS#8 private key buffer and expect success
2. Decode a malformed Ed25519 PKCS#8 buffer whose inner CurvePrivateKey length is 0 but leaves 32 trailing bytes
@expect
1. The well-formed buffer is accepted
2. The malformed buffer is rejected with CRYPT_DECODE_ASN1_BUFF_FAILED
*/
/* BEGIN_CASE */
void SDV_CRYPT_ED25519_PKCS8_INNER_OCTET_LEN_TC001(void)
{
#if defined(HITLS_CRYPTO_ED25519) && defined(HITLS_CRYPTO_KEY_DECODE)
    static uint8_t wellformed[] = {
        0x30, 0x2e,
        0x02, 0x01, 0x00,
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
        0x04, 0x22,
        0x04, 0x20,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static uint8_t malformed[] = {
        0x30, 0x2e,
        0x02, 0x01, 0x00,
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
        0x04, 0x22,
        0x04, 0x00,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    BSL_Buffer encode = {wellformed, sizeof(wellformed)};
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
#ifdef HITLS_CRYPTO_PROVIDER
    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU|CRYPT_EAL_INIT_PROVIDER|CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
#endif

    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encode, NULL, 0, &pkeyCtx),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(pkeyCtx), CRYPT_PKEY_ED25519);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    pkeyCtx = NULL;

    encode.data = malformed;
    encode.dataLen = sizeof(malformed);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encode, NULL, 0, &pkeyCtx),
        CRYPT_DECODE_ASN1_BUFF_FAILED);
    ASSERT_TRUE(pkeyCtx == NULL);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
@test SDV_CRYPT_DECODE_RSAPSS_MGF1_VALIDATE_TC001
@title Test RSA-PSS default parameters and MGF1 validation
@precon None
@step
1. Call CRYPT_EAL_ParseRsaPssAlgParam with valid RSA-PSS params (MGF1 OID), expect success
2. Parse an empty SEQUENCE after explicit parameters and check restored defaults
3. Call CRYPT_EAL_ParseRsaPssAlgParam with invalid RSA-PSS params (non-MGF1 OID), expect CRYPT_DECODE_ERR_RSSPSS
@expect
1. Valid params parse successfully with correct mdId, mgfId, and saltLen
2. Empty parameters restore SHA-1, MGF1-SHA1, and salt length 20 without errors
3. Invalid params return CRYPT_DECODE_ERR_RSSPSS
*/
/* BEGIN_CASE */
void SDV_CRYPT_DECODE_RSAPSS_MGF1_VALIDATE_TC001(void)
{
#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_KEY_DECODE)
    /* RSA-PSS params: SHA-256 hash, MGF1(SHA-256), salt length 32
     * Content of the SEQUENCE (without outer SEQUENCE TLV):
     * [0] { SEQUENCE { OID sha256 } }
     * [1] { SEQUENCE { OID mgf1, SEQUENCE { OID sha256 } } }
     * [2] { INTEGER 32 }
     */
    uint8_t validPssParams[] = {
        0xa0, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0xa1, 0x1a, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08,
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0xa2, 0x03, 0x02, 0x01, 0x20
    };

    /* Invalid: replace MGF1 OID (2a864886f70d010108) with RSASSA-PSS OID (2a864886f70d01010a) */
    uint8_t invalidPssParams[] = {
        0xa0, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0xa1, 0x1a, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0xa2, 0x03, 0x02, 0x01, 0x20
    };

    BSL_ASN1_Buffer validParam = {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        sizeof(validPssParams), validPssParams};
    BSL_ASN1_Buffer invalidParam = {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        sizeof(invalidPssParams), invalidPssParams};
    BSL_ASN1_Buffer emptyParam = {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, NULL};
    CRYPT_RSA_PssPara para = {0};

    ASSERT_EQ(CRYPT_EAL_ParseRsaPssAlgParam(&validParam, &para), CRYPT_SUCCESS);
    ASSERT_EQ(para.mdId, CRYPT_MD_SHA256);
    ASSERT_EQ(para.mgfId, CRYPT_MD_SHA256);
    ASSERT_EQ(para.saltLen, 32);

    ASSERT_EQ(CRYPT_EAL_ParseRsaPssAlgParam(&emptyParam, &para), CRYPT_SUCCESS);
    ASSERT_EQ(para.mdId, CRYPT_MD_SHA1);
    ASSERT_EQ(para.mgfId, CRYPT_MD_SHA1);
    ASSERT_EQ(para.saltLen, 20);
    ASSERT_TRUE(TestIsErrStackEmpty());

    memset(&para, 0, sizeof(para));
    ASSERT_EQ(CRYPT_EAL_ParseRsaPssAlgParam(&invalidParam, &para), CRYPT_DECODE_ERR_RSSPSS);

EXIT:
    TestErrClear();
    return;
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/*
@test SDV_CRYPT_DECODE_RSA_PRIKEY_VERSION_TC001
@title Reject unsupported RSAPrivateKey versions
@step
1. Decode a two-prime PKCS#1 RSA private key with version 0
2. Decode the same structure with invalid version 17
3. Decode the same structure with multi-prime version 1 but without OtherPrimeInfos
4. Decode a multi-prime version 1 structure with OtherPrimeInfos
@expect
1. Version 0 is accepted
2. Version 17 is rejected
3. Version 1 without OtherPrimeInfos is rejected
4. Version 1 is rejected because multi-prime RSA is unsupported and its extra parameters must not be discarded
*/
/* BEGIN_CASE */
void SDV_CRYPT_DECODE_RSA_PRIKEY_VERSION_TC001(void)
{
#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_KEY_DECODE)
    uint8_t twoPrimeKey[] = {
        0x30, 0x1b,
        0x02, 0x01, 0x00, /* version */
        0x02, 0x01, 0x01, /* n */
        0x02, 0x01, 0x03, /* e */
        0x02, 0x01, 0x01, /* d */
        0x02, 0x01, 0x01, /* p */
        0x02, 0x01, 0x01, /* q */
        0x02, 0x01, 0x01, /* dP */
        0x02, 0x01, 0x01, /* dQ */
        0x02, 0x01, 0x01  /* qInv */
    };
    uint8_t multiPrimeKey[] = {
        0x30, 0x26,
        0x02, 0x01, 0x01, /* version */
        0x02, 0x01, 0x01, /* n */
        0x02, 0x01, 0x03, /* e */
        0x02, 0x01, 0x01, /* d */
        0x02, 0x01, 0x01, /* p */
        0x02, 0x01, 0x01, /* q */
        0x02, 0x01, 0x01, /* dP */
        0x02, 0x01, 0x01, /* dQ */
        0x02, 0x01, 0x01, /* qInv */
        0x30, 0x09,
        0x02, 0x01, 0x01, /* otherPrimeInfo.prime */
        0x02, 0x01, 0x01, /* otherPrimeInfo.exponent */
        0x02, 0x01, 0x01  /* otherPrimeInfo.coefficient */
    };
    BSL_ASN1_Buffer asn1[CRYPT_RSA_PRV_OTHER_PRIME_IDX + 1] = {0};

    ASSERT_EQ(CRYPT_DECODE_RsaPrikeyAsn1Buff(twoPrimeKey, sizeof(twoPrimeKey), asn1,
        CRYPT_RSA_PRV_OTHER_PRIME_IDX + 1), CRYPT_SUCCESS);

    twoPrimeKey[4] = 17;
    ASSERT_EQ(CRYPT_DECODE_RsaPrikeyAsn1Buff(twoPrimeKey, sizeof(twoPrimeKey), asn1,
        CRYPT_RSA_PRV_OTHER_PRIME_IDX + 1), CRYPT_DECODE_ASN1_BUFF_FAILED);

    twoPrimeKey[4] = 1;
    ASSERT_EQ(CRYPT_DECODE_RsaPrikeyAsn1Buff(twoPrimeKey, sizeof(twoPrimeKey), asn1,
        CRYPT_RSA_PRV_OTHER_PRIME_IDX + 1), CRYPT_DECODE_ASN1_BUFF_FAILED);

    ASSERT_EQ(CRYPT_DECODE_RsaPrikeyAsn1Buff(multiPrimeKey, sizeof(multiPrimeKey), asn1,
        CRYPT_RSA_PRV_OTHER_PRIME_IDX + 1), CRYPT_DECODE_ASN1_BUFF_FAILED);

EXIT:
    return;
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_PROVIDER_DECODE_BUFF_KEY_ALGID_TC001
 * @title Test CRYPT_EAL_ProviderDecodeBuffKey with mismatched pkeyAlgId
 * @precon None
 * @brief
 *    1. Read key file into buffer
 *    2. Decode with mismatched pkeyAlgId, expect CRYPT_EAL_ERR_ALGID
 *    3. Decode with BSL_CID_UNKNOWN (no alg check), expect success
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_PROVIDER_DECODE_BUFF_KEY_ALGID_TC001(char *path, char *formatStr, char *typeStr,
    int mismatchedAlgId, int correctAlgId)
{
#ifndef HITLS_CRYPTO_PROVIDER
    (void)path;
    (void)formatStr;
    (void)typeStr;
    (void)mismatchedAlgId;
    (void)correctAlgId;
    SKIP_TEST();
#else
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    uint8_t *data = NULL;
    uint32_t dataLen = 0;

    ASSERT_EQ(BSL_SAL_ReadFile(path, &data, &dataLen), BSL_SUCCESS);
    BSL_Buffer encode = {data, dataLen};

    /* Step 1: Decode with mismatched pkeyAlgId, expect CRYPT_EAL_ERR_ALGID */
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, mismatchedAlgId, formatStr, typeStr, &encode,
        NULL, &pkeyCtx), CRYPT_EAL_ERR_ALGID);
    ASSERT_TRUE(pkeyCtx == NULL);

    /* Step 2: Decode with BSL_CID_UNKNOWN (no alg check), expect success */
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, formatStr, typeStr, &encode,
        NULL, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(pkeyCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGetId(pkeyCtx), correctAlgId);

    /* Step 3: Decode with matching pkeyAlgId, expect success */
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    pkeyCtx = NULL;
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, correctAlgId, formatStr, typeStr, &encode,
        NULL, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(pkeyCtx != NULL);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(data);
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_PROVIDER_DECODE_BUFF_KEY_COMPOSITE_TC001
 * @title Test composite key decode through ProviderDecodeBuffKey on decoder-chain path
 * @precon None
 * @brief
 *    1. Build with HITLS_CRYPTO_PROVIDER, HITLS_CRYPTO_KEY_DECODE_CHAIN and HITLS_CRYPTO_COMPOSITE_SIGN enabled
 *    2. Read composite DER key file into buffer
 *    3. Decode with CRYPT_EAL_ProviderDecodeBuffKey
 *    4. On success, verify the decoded key is composite and paraId matches the input OID
 *    5. On failure, verify the decoder returns the expected composite-specific error
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_PROVIDER_DECODE_BUFF_KEY_COMPOSITE_TC001(char *path, char *formatStr, char *typeStr,
    int expectRet, int expectParaId)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_CRYPTO_KEY_DECODE_CHAIN) || !defined(HITLS_CRYPTO_COMPOSITE_SIGN)
    (void)path;
    (void)formatStr;
    (void)typeStr;
    (void)expectRet;
    (void)expectParaId;
    SKIP_TEST();
#else
    uint8_t *data = NULL;
    uint32_t dataLen = 0;
    int32_t paraId = BSL_CID_UNKNOWN;
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;

    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);

    ASSERT_EQ(BSL_SAL_ReadFile(path, &data, &dataLen), BSL_SUCCESS);
    BSL_Buffer encode = {data, dataLen};

    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, formatStr, typeStr, &encode,
        NULL, &pkeyCtx), expectRet);
    if (expectRet == CRYPT_SUCCESS) {
        ASSERT_TRUE(pkeyCtx != NULL);
        ASSERT_EQ(CRYPT_EAL_PkeyGetId(pkeyCtx), CRYPT_PKEY_COMPOSITE);
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pkeyCtx, CRYPT_CTRL_GET_PARAID, &paraId, sizeof(paraId)), CRYPT_SUCCESS);
        ASSERT_EQ(paraId, expectParaId);
        ASSERT_TRUE(TestIsErrStackEmpty());
    } else {
        ASSERT_TRUE(pkeyCtx == NULL);
        TestErrClear();
    }

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_FREE(data);
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPT_PKCS8_EMPTY_PUBLIC_KEY_TC001
 * @title  Reject an empty OneAsymmetricKey publicKey field for a non-strict OID.
 * @expect The generic PKCS#8 parser rejects an empty field and accepts a non-empty field.
 */
/* BEGIN_CASE */
void SDV_CRYPT_PKCS8_EMPTY_PUBLIC_KEY_TC001(void)
{
#if !defined(HITLS_CRYPTO_KEY_DECODE)
    SKIP_TEST();
#else
    static uint8_t emptyPublicKey[] = {
        0x30, 0x17, 0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x01, 0x00, 0x81, 0x00
    };
    static uint8_t nonEmptyPublicKey[] = {
        0x30, 0x19, 0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x01, 0x00, 0x81, 0x02, 0x00, 0x00
    };
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo info = {0};

    ASSERT_NE(CRYPT_DECODE_Pkcs8Info(emptyPublicKey, sizeof(emptyPublicKey), NULL, &info), CRYPT_SUCCESS);
    info = (CRYPT_ENCODE_DECODE_Pk8PrikeyInfo){0};
    ASSERT_EQ(CRYPT_DECODE_Pkcs8Info(nonEmptyPublicKey, sizeof(nonEmptyPublicKey), NULL, &info), CRYPT_SUCCESS);
    ASSERT_NE(info.publicKey.buff, NULL);
    ASSERT_EQ(info.publicKey.len, 1);
    ASSERT_EQ(info.publicKey.unusedBits, 0);
EXIT:
    return;
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPT_PQC_KEY_ALG_PARAM_ABSENT_TC001
 * @title  Reject PQC SPKI/PKCS#8 AlgorithmIdentifier parameters.
 * @brief  Decode DER through the local and provider codecs.
 * @expect Parameters must be absent, including for HSS under RFC 9802 Section 4.
 */
/* BEGIN_CASE */
void SDV_CRYPT_PQC_KEY_ALG_PARAM_ABSENT_TC001(int keyType, int expectRet, Hex *der)
{
#if !defined(HITLS_CRYPTO_KEY_DECODE)
    (void)keyType;
    (void)expectRet;
    (void)der;
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *decodedKey = NULL;
    BSL_Buffer encoded = {der->x, der->len};

    ASSERT_EQ(CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, keyType, &encoded, NULL, 0, &decodedKey), expectRet);
    ASSERT_TRUE(decodedKey == NULL);
    TestErrClear();
#ifdef HITLS_CRYPTO_PROVIDER
    const char *keyTypeStr = keyType == CRYPT_PUBKEY_SUBKEY ? "PUBKEY_SUBKEY" : "PRIKEY_PKCS8_UNENCRYPT";
    ASSERT_NE(
        CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", keyTypeStr, &encoded, NULL, &decodedKey),
        CRYPT_SUCCESS);
    ASSERT_TRUE(decodedKey == NULL);
    TestErrClear();
    if (keyType == CRYPT_PUBKEY_SUBKEY) {
        uint8_t *inner = encoded.data;
        uint32_t remaining = encoded.dataLen;
        uint32_t innerLen = 0;
        ASSERT_EQ(
            BSL_ASN1_DecodeTagLen(BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, &inner, &remaining, &innerLen),
            BSL_SUCCESS);
        BSL_Buffer innerEncoded = {inner, innerLen};
        ASSERT_NE(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PUBKEY_SUBKEY_WITHOUT_SEQ",
                                                  &innerEncoded, NULL, &decodedKey),
                  CRYPT_SUCCESS);
        ASSERT_TRUE(decodedKey == NULL);
        TestErrClear();
    }
#endif

EXIT:
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    TestErrClear();
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER);
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPT_EAL_PROVIDER_COMPOSITE_SIGN_VERIFY_TC001
 * @title Test composite Sign/Verify and SignData/VerifyData after provider decoder-chain decode
 * @precon None
 * @brief
 *    1. Build with HITLS_CRYPTO_PROVIDER, HITLS_CRYPTO_KEY_DECODE_CHAIN and HITLS_CRYPTO_COMPOSITE_SIGN enabled
 *    2. Read composite DER private/public key files into buffers
 *    3. Decode private/public keys with CRYPT_EAL_ProviderDecodeBuffKey
 *    4. Perform Sign/Verify on the message with the decoded composite key pair
 *    5. Perform SignData/VerifyData on the digest of the same message, using the mdId passed by the test data
 */
/* BEGIN_CASE */
void SDV_CRYPT_EAL_PROVIDER_COMPOSITE_SIGN_VERIFY_TC001(char *prvPath, char *pubPath, int mdId, Hex *msg)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_CRYPTO_KEY_DECODE_CHAIN) || !defined(HITLS_CRYPTO_COMPOSITE_SIGN)
    (void)prvPath;
    (void)pubPath;
    (void)mdId;
    (void)msg;
    SKIP_TEST();
#else
    uint8_t *prvData = NULL;
    uint8_t *pubData = NULL;
    uint32_t prvDataLen = 0;
    uint32_t pubDataLen = 0;
    uint8_t *sign = NULL;
    uint8_t *signData = NULL;
    uint32_t signLen = 0;
    uint32_t curSignLen = 0;
    uint32_t curSignDataLen = 0;
    uint8_t digest[64] = {0};
    uint32_t digestLen = sizeof(digest);
    CRYPT_EAL_PkeyCtx *prvCtx = NULL;
    CRYPT_EAL_PkeyCtx *pubCtx = NULL;

    CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    ASSERT_EQ(BSL_SAL_ReadFile(prvPath, &prvData, &prvDataLen), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ReadFile(pubPath, &pubData, &pubDataLen), BSL_SUCCESS);
    BSL_Buffer prvEncode = {prvData, prvDataLen};
    BSL_Buffer pubEncode = {pubData, pubDataLen};
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PRIKEY_PKCS8_UNENCRYPT",
        &prvEncode, NULL, &prvCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PUBKEY_SUBKEY",
        &pubEncode, NULL, &pubCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(prvCtx != NULL);
    ASSERT_TRUE(pubCtx != NULL);

    signLen = CRYPT_EAL_PkeyGetSignLen(prvCtx);
    ASSERT_TRUE(signLen > 0);
    sign = BSL_SAL_Malloc(signLen);
    signData = BSL_SAL_Malloc(signLen);
    ASSERT_TRUE(sign != NULL);
    ASSERT_TRUE(signData != NULL);

    curSignLen = signLen;
    ASSERT_EQ(CRYPT_EAL_PkeySign(prvCtx, mdId, msg->x, msg->len, sign, &curSignLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(pubCtx, mdId, msg->x, msg->len, sign, curSignLen), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_Md(mdId, msg->x, msg->len, digest, &digestLen), CRYPT_SUCCESS);

    curSignDataLen = signLen;
    ASSERT_EQ(CRYPT_EAL_PkeySignData(prvCtx, digest, digestLen, signData, &curSignDataLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerifyData(pubCtx, digest, digestLen, signData, curSignDataLen), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_Free(signData);
    BSL_SAL_Free(sign);
    CRYPT_EAL_PkeyFreeCtx(pubCtx);
    CRYPT_EAL_PkeyFreeCtx(prvCtx);
    BSL_SAL_FREE(pubData);
    BSL_SAL_FREE(prvData);
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPT_PQC_SPKI_UNUSED_BITS_TC001
 * @title  Reject non-zero unused bits in ML-DSA and SLH-DSA SPKI.
 * @brief  Decode a fixed SPKI whose BIT STRING has non-zero unused bits.
 * @expect Both the local codec and provider decoder reject the modified SPKI.
 */
/* BEGIN_CASE */
void SDV_CRYPT_PQC_SPKI_UNUSED_BITS_TC001(int expectRet, Hex *der)
{
#if !defined(HITLS_CRYPTO_KEY_DECODE)
    (void)expectRet;
    (void)der;
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *decodedKey = NULL;
    BSL_Buffer encoded = {der->x, der->len};

    ASSERT_EQ(CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &encoded, NULL, 0, &decodedKey),
        expectRet);
    ASSERT_TRUE(decodedKey == NULL);
    TestErrClear();
#ifdef HITLS_CRYPTO_PROVIDER
    ASSERT_NE(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PUBKEY_SUBKEY", &encoded,
        NULL, &decodedKey),
        CRYPT_SUCCESS);
    ASSERT_TRUE(decodedKey == NULL);
    TestErrClear();
#endif

EXIT:
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    TestErrClear();
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPT_PQC_SPKI_KEY_LENGTH_TC001
 * @title  Reject PQC SPKI public keys whose raw key length is not exact.
 * @expect Local and provider decoders reject expected-1 and expected+1 raw key lengths.
 */
/* BEGIN_CASE */
void SDV_CRYPT_PQC_SPKI_KEY_LENGTH_TC001(int expectRet, Hex *der)
{
#if !defined(HITLS_CRYPTO_KEY_DECODE)
    (void)expectRet;
    (void)der;
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *decodedKey = NULL;
    BSL_Buffer encoded = {der->x, der->len};

    ASSERT_EQ(CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &encoded, NULL, 0, &decodedKey),
        expectRet);
    ASSERT_TRUE(decodedKey == NULL);
    TestErrClear();
#ifdef HITLS_CRYPTO_PROVIDER
    ASSERT_NE(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PUBKEY_SUBKEY", &encoded,
        NULL, &decodedKey), CRYPT_SUCCESS);
    ASSERT_TRUE(decodedKey == NULL);
    TestErrClear();
#endif

EXIT:
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    TestErrClear();
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPT_SLH_DSA_24_PROFILE_CODEC_TC001
 * @title  Round-trip one PureSLH-DSA or HashSLH-DSA SPKI and PKCS#8 profile identity.
 * @expect Both local and provider decoder paths preserve the exact one of 24 OIDs.
 */
/* BEGIN_CASE */
void SDV_CRYPT_SLH_DSA_24_PROFILE_CODEC_TC001(int profile, int isProvider)
{
#if !defined(HITLS_CRYPTO_SLH_DSA) || !defined(HITLS_CRYPTO_KEY_ENCODE) || !defined(HITLS_CRYPTO_KEY_DECODE)
    (void)profile;
    (void)isProvider;
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *key = NULL;
    CRYPT_EAL_PkeyCtx *decodedKey = NULL;
    BSL_Buffer spki = {0};
    BSL_Buffer pkcs8 = {0};
    BSL_Buffer reencoded = {0};
    uint8_t rawKey[4 * 32] = {0};

    ASSERT_EQ(CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND),
        CRYPT_SUCCESS);
    TestMemInit();
    key = TestPkeyNewCtx(NULL, CRYPT_PKEY_SLH_DSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_NE(key, NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(key, profile), CRYPT_SUCCESS);
    uint32_t n = 0;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_GET_SLH_DSA_KEY_LEN, &n, sizeof(n)), CRYPT_SUCCESS);
    (void)memset(rawKey, 0x5a, sizeof(rawKey));
    CRYPT_EAL_PkeyPrv prv = {
        .id = CRYPT_PKEY_SLH_DSA,
        .key.slhDsaPrv = {
            .seed = rawKey,
            .prf = rawKey + n,
            .pub = {.seed = rawKey + 2 * n, .root = rawKey + 3 * n, .len = n},
        },
    };
    CRYPT_EAL_PkeyPub pub = {
        .id = CRYPT_PKEY_SLH_DSA,
        .key.slhDsaPub = {.seed = rawKey + 2 * n, .root = rawKey + 3 * n, .len = n},
    };
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(key, &prv), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(key, &pub), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(key, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &spki), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(key, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &pkcs8),
        CRYPT_SUCCESS);

#ifdef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PUBKEY_SUBKEY", &spki, NULL,
            &decodedKey), CRYPT_SUCCESS);
    } else
#endif
    {
        ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &spki, NULL, 0, &decodedKey),
            CRYPT_SUCCESS);
    }
    int32_t paraId = BSL_CID_UNKNOWN;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(decodedKey, CRYPT_CTRL_GET_PARAID, &paraId, sizeof(paraId)), CRYPT_SUCCESS);
    ASSERT_EQ(paraId, profile);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(decodedKey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &reencoded),
        CRYPT_SUCCESS);
    ASSERT_COMPARE("SLH-DSA SPKI round trip", reencoded.data, reencoded.dataLen, spki.data, spki.dataLen);
    BSL_SAL_FREE(reencoded.data);
    reencoded.dataLen = 0;
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    decodedKey = NULL;

#ifdef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PRIKEY_PKCS8_UNENCRYPT",
            &pkcs8, NULL, &decodedKey), CRYPT_SUCCESS);
    } else
#endif
    {
        ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &pkcs8, NULL, 0,
            &decodedKey), CRYPT_SUCCESS);
    }
    paraId = BSL_CID_UNKNOWN;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(decodedKey, CRYPT_CTRL_GET_PARAID, &paraId, sizeof(paraId)), CRYPT_SUCCESS);
    ASSERT_EQ(paraId, profile);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(decodedKey, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        &reencoded), CRYPT_SUCCESS);
    ASSERT_COMPARE("SLH-DSA PKCS8 round trip", reencoded.data, reencoded.dataLen, pkcs8.data, pkcs8.dataLen);
    BSL_SAL_FREE(reencoded.data);
    reencoded.dataLen = 0;

EXIT:
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_SAL_FREE(spki.data);
    BSL_SAL_FREE(pkcs8.data);
    BSL_SAL_FREE(reencoded.data);
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPT_MLDSA_3_PROFILE_CODEC_TC001
 * @title  Round-trip all three ML-DSA profiles through SPKI and PKCS#8.
 * @expect Local and provider paths preserve the exact profile and DER, and the
 *         decoded private/public contexts can sign and verify.
 */
/* BEGIN_CASE */
void SDV_CRYPT_MLDSA_3_PROFILE_CODEC_TC001(int paraId, int isProvider)
{
#if !defined(HITLS_CRYPTO_MLDSA) || !defined(HITLS_CRYPTO_KEY_ENCODE) || !defined(HITLS_CRYPTO_KEY_DECODE)
    (void)paraId;
    (void)isProvider;
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *key = NULL;
    CRYPT_EAL_PkeyCtx *pubKey = NULL;
    CRYPT_EAL_PkeyCtx *prvKey = NULL;
    BSL_Buffer spki = {0};
    BSL_Buffer pkcs8 = {0};
    BSL_Buffer reencoded = {0};
    uint8_t message[] = {0x4d, 0x4c, 0x2d, 0x44, 0x53, 0x41};
    uint8_t *signature = NULL;
    uint32_t signatureLen = 0;

    ASSERT_EQ(CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND),
        CRYPT_SUCCESS);
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
#ifdef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        key = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_ML_DSA, CRYPT_EAL_PKEY_SIGN_OPERATE,
            "provider=default");
    } else
#endif
    {
        (void)isProvider;
        key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_DSA);
    }
    ASSERT_NE(key, NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(key, paraId), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(key), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(key, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &spki), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(key, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &pkcs8),
        CRYPT_SUCCESS);

#ifdef HITLS_CRYPTO_PROVIDER
    if (isProvider != 0) {
        ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PUBKEY_SUBKEY", &spki,
            NULL, &pubKey), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PRIKEY_PKCS8_UNENCRYPT",
            &pkcs8, NULL, &prvKey), CRYPT_SUCCESS);
    } else
#endif
    {
        ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &spki, NULL, 0, &pubKey),
            CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &pkcs8, NULL, 0, &prvKey),
            CRYPT_SUCCESS);
    }
    int32_t decodedParaId = BSL_CID_UNKNOWN;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pubKey, CRYPT_CTRL_GET_PARAID, &decodedParaId, sizeof(decodedParaId)),
        CRYPT_SUCCESS);
    ASSERT_EQ(decodedParaId, paraId);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pubKey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &reencoded),
        CRYPT_SUCCESS);
    ASSERT_COMPARE("ML-DSA SPKI round trip", reencoded.data, reencoded.dataLen, spki.data, spki.dataLen);
    BSL_SAL_FREE(reencoded.data);
    reencoded.dataLen = 0;

    decodedParaId = BSL_CID_UNKNOWN;
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_GET_PARAID, &decodedParaId, sizeof(decodedParaId)),
        CRYPT_SUCCESS);
    ASSERT_EQ(decodedParaId, paraId);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(prvKey, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &reencoded),
        CRYPT_SUCCESS);
    ASSERT_COMPARE("ML-DSA PKCS8 round trip", reencoded.data, reencoded.dataLen, pkcs8.data, pkcs8.dataLen);

    signatureLen = CRYPT_EAL_PkeyGetSignLen(prvKey);
    signature = BSL_SAL_Malloc(signatureLen);
    ASSERT_NE(signature, NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySign(prvKey, CRYPT_MD_SHA256, message, sizeof(message), signature, &signatureLen),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(pubKey, CRYPT_MD_SHA256, message, sizeof(message), signature, signatureLen),
        CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(key);
    CRYPT_EAL_PkeyFreeCtx(pubKey);
    CRYPT_EAL_PkeyFreeCtx(prvKey);
    BSL_SAL_FREE(spki.data);
    BSL_SAL_FREE(pkcs8.data);
    BSL_SAL_FREE(reencoded.data);
    BSL_SAL_FREE(signature);
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPT_ONE_ASYMMETRIC_KEY_ENCODE_TC001
 * @title  Encode and decode an SLH-DSA RFC 5958 OneAsymmetricKey.
 * @expect The presence marker produces version 1 with the publicKey exported
 *         from the key context, and PKCS#8 encryption preserves the version 1 payload.
 */
/* BEGIN_CASE */
void SDV_CRYPT_ONE_ASYMMETRIC_KEY_ENCODE_TC001(char *path)
{
#if !defined(HITLS_CRYPTO_SLH_DSA) || !defined(HITLS_CRYPTO_KEY_ENCODE) || !defined(HITLS_CRYPTO_KEY_DECODE)
    (void)path;
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *key = NULL;
    CRYPT_EAL_PkeyCtx *decodedKey = NULL;
    BSL_Buffer oneKey = {0};
    BSL_Buffer pkcs8 = {0};
#ifdef HITLS_CRYPTO_KEY_EPKI
    BSL_Buffer encrypted = {0};
    BSL_Buffer decrypted = {0};
    uint8_t pwd[] = {0x31, 0x32, 0x33, 0x34};
    BSL_Buffer pwdBuffer = {pwd, sizeof(pwd)};
    uint32_t deriveMode = CRYPT_DERIVE_PBKDF2;
    uint32_t pbesId = BSL_CID_PBES2;
    uint32_t pbkdfId = BSL_CID_PBKDF2;
    uint32_t hmacId = CRYPT_MAC_HMAC_SHA256;
    uint32_t symId = CRYPT_CIPHER_AES256_CBC;
    uint32_t saltLen = 16;
    uint32_t iteration = 2048;
#endif
    uint8_t rawKey[4 * 16] = {0};
    BSL_Param oneKeyParam[] = {
        {CRYPT_PARAM_ENCODE_ONE_ASYMMETRIC_KEY, BSL_PARAM_TYPE_BOOL, rawKey, sizeof(rawKey), sizeof(rawKey)},
#ifdef HITLS_CRYPTO_KEY_EPKI
        {CRYPT_PARAM_ENCODE_DERIVE_MODE, BSL_PARAM_TYPE_UINT32, &deriveMode, sizeof(deriveMode), 0},
        {CRYPT_PARAM_ENCODE_PBES_ID, BSL_PARAM_TYPE_UINT32, &pbesId, sizeof(pbesId), 0},
        {CRYPT_PARAM_ENCODE_PBKDF_ID, BSL_PARAM_TYPE_UINT32, &pbkdfId, sizeof(pbkdfId), 0},
        {CRYPT_PARAM_ENCODE_HMAC_ID, BSL_PARAM_TYPE_UINT32, &hmacId, sizeof(hmacId), 0},
        {CRYPT_PARAM_ENCODE_SYM_ID, BSL_PARAM_TYPE_UINT32, &symId, sizeof(symId), 0},
        {CRYPT_PARAM_ENCODE_SALT_LEN, BSL_PARAM_TYPE_UINT32, &saltLen, sizeof(saltLen), 0},
        {CRYPT_PARAM_ENCODE_PASSWORD, BSL_PARAM_TYPE_OCTETS, pwd, sizeof(pwd), 0},
        {CRYPT_PARAM_ENCODE_ITERATION, BSL_PARAM_TYPE_UINT32, &iteration, sizeof(iteration), 0},
#endif
        BSL_PARAM_END,
    };

    ASSERT_EQ(CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND),
        CRYPT_SUCCESS);
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_SLH_DSA);
    ASSERT_NE(key, NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(key, CRYPT_SLH_DSA_SHA2_128S), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(key), CRYPT_SUCCESS);
    CRYPT_EAL_PkeyPrv prv = {0};
    prv.id = CRYPT_PKEY_SLH_DSA;
    prv.key.slhDsaPrv.seed = rawKey;
    prv.key.slhDsaPrv.prf = rawKey + 16;
    prv.key.slhDsaPrv.pub.seed = rawKey + 32;
    prv.key.slhDsaPrv.pub.root = rawKey + 48;
    prv.key.slhDsaPrv.pub.len = 16;
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(key, &prv), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, oneKeyParam, BSL_FORMAT_ASN1,
        CRYPT_PRIKEY_PKCS8_UNENCRYPT, &oneKey), CRYPT_SUCCESS);

    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo info = {0};
    ASSERT_EQ(CRYPT_DECODE_Pkcs8Info(oneKey.data, oneKey.dataLen, NULL, &info), CRYPT_SUCCESS);
    ASSERT_EQ(info.version, 1);
    ASSERT_EQ(info.attributes.tag, 0);
    ASSERT_NE(info.publicKey.buff, NULL);
    ASSERT_EQ(info.publicKey.len, 32);
    ASSERT_COMPARE("public key", info.publicKey.buff, info.publicKey.len, rawKey + 32, 32);

    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &oneKey, NULL, 0, &decodedKey),
        CRYPT_SUCCESS);
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    decodedKey = NULL;
#ifdef HITLS_CRYPTO_PROVIDER
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PRIKEY_PKCS8_UNENCRYPT", &oneKey,
        NULL, &decodedKey),
        CRYPT_SUCCESS);
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    decodedKey = NULL;
#endif

#ifdef HITLS_CRYPTO_KEY_EPKI
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, oneKeyParam, BSL_FORMAT_ASN1,
        CRYPT_PRIKEY_PKCS8_ENCRYPT, &encrypted), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_DECODE_Pkcs8PrvDecrypt(NULL, NULL, &encrypted, &pwdBuffer, NULL, &decrypted), CRYPT_SUCCESS);
    ASSERT_COMPARE("encrypted OneAsymmetricKey", decrypted.data, decrypted.dataLen, oneKey.data, oneKey.dataLen);
    BSL_SAL_ClearFree(decrypted.data, decrypted.dataLen);
    decrypted = (BSL_Buffer){0};
    BSL_SAL_FREE(encrypted.data);
    encrypted.dataLen = 0;

    ASSERT_EQ(CRYPT_EAL_ProviderEncodeBuffKeyEx(NULL, NULL, key, oneKeyParam, "ASN1",
        "PRIKEY_PKCS8_ENCRYPT", &encrypted), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_DECODE_Pkcs8PrvDecrypt(NULL, NULL, &encrypted, &pwdBuffer, NULL, &decrypted), CRYPT_SUCCESS);
    ASSERT_COMPARE("provider encrypted OneAsymmetricKey", decrypted.data, decrypted.dataLen, oneKey.data,
        oneKey.dataLen);
    BSL_SAL_ClearFree(decrypted.data, decrypted.dataLen);
    decrypted = (BSL_Buffer){0};
    BSL_SAL_FREE(encrypted.data);
    encrypted.dataLen = 0;

#ifdef HITLS_BSL_SAL_FILE
    ASSERT_EQ(CRYPT_EAL_EncodeFileKeyEx(key, oneKeyParam, BSL_FORMAT_ASN1,
        CRYPT_PRIKEY_PKCS8_ENCRYPT, path), CRYPT_SUCCESS);
    ASSERT_EQ(BSL_SAL_ReadFile(path, &encrypted.data, &encrypted.dataLen), BSL_SUCCESS);
    ASSERT_EQ(CRYPT_DECODE_Pkcs8PrvDecrypt(NULL, NULL, &encrypted, &pwdBuffer, NULL, &decrypted), CRYPT_SUCCESS);
    ASSERT_COMPARE("file encrypted OneAsymmetricKey", decrypted.data, decrypted.dataLen, oneKey.data, oneKey.dataLen);
    BSL_SAL_ClearFree(decrypted.data, decrypted.dataLen);
    decrypted = (BSL_Buffer){0};
    BSL_SAL_FREE(encrypted.data);
    encrypted.dataLen = 0;

    ASSERT_EQ(CRYPT_EAL_ProviderEncodeFileKeyEx(NULL, NULL, key, oneKeyParam, "ASN1",
        "PRIKEY_PKCS8_ENCRYPT", path), CRYPT_SUCCESS);
    ASSERT_EQ(BSL_SAL_ReadFile(path, &encrypted.data, &encrypted.dataLen), BSL_SUCCESS);
    ASSERT_EQ(CRYPT_DECODE_Pkcs8PrvDecrypt(NULL, NULL, &encrypted, &pwdBuffer, NULL, &decrypted), CRYPT_SUCCESS);
    ASSERT_COMPARE("provider file encrypted OneAsymmetricKey", decrypted.data, decrypted.dataLen, oneKey.data,
        oneKey.dataLen);
#else
    (void)path;
#endif
#else
    (void)path;
#endif

    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(key, NULL, BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &pkcs8), CRYPT_SUCCESS);
    info = (CRYPT_ENCODE_DECODE_Pk8PrikeyInfo){0};
    ASSERT_EQ(CRYPT_DECODE_Pkcs8Info(pkcs8.data, pkcs8.dataLen, NULL, &info), CRYPT_SUCCESS);
    ASSERT_EQ(info.version, 0);
    ASSERT_EQ(info.attributes.tag, 0);
    ASSERT_EQ(info.publicKey.buff, NULL);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_SAL_FREE(oneKey.data);
    BSL_SAL_FREE(pkcs8.data);
#ifdef HITLS_CRYPTO_KEY_EPKI
    BSL_SAL_ClearFree(decrypted.data, decrypted.dataLen);
    BSL_SAL_FREE(encrypted.data);
#endif
#ifdef HITLS_BSL_SAL_FILE
    remove(path);
#endif
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPT_SLH_DSA_ONE_ASYMMETRIC_KEY_ROOT_MISMATCH_TC001
 * @title  Reject an SLH-DSA OneAsymmetricKey whose encoded public root is invalid.
 * @expect Local and provider decoders reject the fixed malformed DER key.
 */
/* BEGIN_CASE */
void SDV_CRYPT_SLH_DSA_ONE_ASYMMETRIC_KEY_ROOT_MISMATCH_TC001(Hex *der)
{
#if !defined(HITLS_CRYPTO_SLH_DSA_CHECK) || !defined(HITLS_CRYPTO_KEY_DECODE)
    (void)der;
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *decodedKey = NULL;
    BSL_Buffer encoded = {der->x, der->len};

    ASSERT_EQ(CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encoded, NULL, 0, &decodedKey),
        CRYPT_SLHDSA_ERR_ROOT_MISMATCH);
    ASSERT_TRUE(decodedKey == NULL);
    TestErrClear();
#ifdef HITLS_CRYPTO_PROVIDER
    ASSERT_NE(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PRIKEY_PKCS8_UNENCRYPT",
        &encoded, NULL, &decodedKey), CRYPT_SUCCESS);
    ASSERT_TRUE(decodedKey == NULL);
    TestErrClear();
#endif

EXIT:
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    TestErrClear();
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPT_MLDSA_ONE_ASYMMETRIC_KEY_ENCODE_TC001
 * @title  Encode and decode an ML-DSA RFC 5958 OneAsymmetricKey.
 * @expect The presence marker produces version 1 with a publicKey accepted by
 *         the local and provider decoder paths.
 */
/* BEGIN_CASE */
void SDV_CRYPT_MLDSA_ONE_ASYMMETRIC_KEY_ENCODE_TC001(void)
{
#if !defined(HITLS_CRYPTO_MLDSA) || !defined(HITLS_CRYPTO_KEY_ENCODE) || !defined(HITLS_CRYPTO_KEY_DECODE)
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *key = NULL;
    CRYPT_EAL_PkeyCtx *decodedKey = NULL;
    BSL_Buffer oneKey = {0};
    BSL_Param oneKeyParam[] = {
        {CRYPT_PARAM_ENCODE_ONE_ASYMMETRIC_KEY, BSL_PARAM_TYPE_OCTETS, NULL, 0, 0},
        BSL_PARAM_END,
    };

    ASSERT_EQ(CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND),
        CRYPT_SUCCESS);
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_DSA);
    ASSERT_NE(key, NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(key, CRYPT_MLDSA_TYPE_MLDSA_44), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(key), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKeyEx(key, oneKeyParam, BSL_FORMAT_ASN1,
        CRYPT_PRIKEY_PKCS8_UNENCRYPT, &oneKey), CRYPT_SUCCESS);

    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo info = {0};
    ASSERT_EQ(CRYPT_DECODE_Pkcs8Info(oneKey.data, oneKey.dataLen, NULL, &info), CRYPT_SUCCESS);
    ASSERT_EQ(info.version, 1);
    ASSERT_NE(info.publicKey.buff, NULL);
    ASSERT_TRUE(info.publicKey.len != 0);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &oneKey, NULL, 0, &decodedKey),
        CRYPT_SUCCESS);
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    decodedKey = NULL;
#ifdef HITLS_CRYPTO_PROVIDER
    ASSERT_EQ(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PRIKEY_PKCS8_UNENCRYPT", &oneKey,
        NULL, &decodedKey),
        CRYPT_SUCCESS);
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    decodedKey = NULL;
#endif

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_SAL_FREE(oneKey.data);
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPT_MLDSA_PKCS8_UNUSED_BITS_TC001
 * @title  Reject non-zero unused bits in an ML-DSA RFC 5958 OneAsymmetricKey.
 * @brief  Decode a fixed malformed DER OneAsymmetricKey through both decoder paths.
 * @expect The local codec returns BSL_ASN1_ERR_DECODE_BIT_STRING and the
 *         provider decoder rejects the malformed key.
 */
/* BEGIN_CASE */
void SDV_CRYPT_MLDSA_PKCS8_UNUSED_BITS_TC001(Hex *der)
{
#if !defined(HITLS_CRYPTO_MLDSA) || !defined(HITLS_CRYPTO_KEY_DECODE)
    (void)der;
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *decodedKey = NULL;
    BSL_Buffer encoded = {der->x, der->len};

    ASSERT_EQ(CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encoded, NULL, 0, &decodedKey),
        BSL_ASN1_ERR_DECODE_BIT_STRING);
    ASSERT_TRUE(decodedKey == NULL);
    TestErrClear();
#ifdef HITLS_CRYPTO_PROVIDER
    ASSERT_NE(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PRIKEY_PKCS8_UNENCRYPT",
        &encoded, NULL, &decodedKey), CRYPT_SUCCESS);
    ASSERT_TRUE(decodedKey == NULL);
    TestErrClear();
#endif

EXIT:
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    TestErrClear();
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPT_PQC_ONE_ASYMMETRIC_KEY_STRICT_TC001
 * @title  Reject malformed PQC OneAsymmetricKey version, publicKey and trailing-data combinations.
 * @expect Local and provider decoders reject every non-canonical RFC 5958 container.
 */
/* BEGIN_CASE */
void SDV_CRYPT_PQC_ONE_ASYMMETRIC_KEY_STRICT_TC001(int expectRet, Hex *der)
{
#if !defined(HITLS_CRYPTO_KEY_DECODE)
    (void)expectRet;
    (void)der;
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *decodedKey = NULL;
    BSL_Buffer encoded = {der->x, der->len};

    ASSERT_EQ(CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &encoded, NULL, 0,
        &decodedKey), expectRet);
    ASSERT_TRUE(decodedKey == NULL);
    TestErrClear();
#ifdef HITLS_CRYPTO_PROVIDER
    ASSERT_NE(CRYPT_EAL_ProviderDecodeBuffKey(NULL, NULL, BSL_CID_UNKNOWN, "ASN1", "PRIKEY_PKCS8_UNENCRYPT",
        &encoded, NULL, &decodedKey), CRYPT_SUCCESS);
    ASSERT_TRUE(decodedKey == NULL);
    TestErrClear();
#endif

EXIT:
    CRYPT_EAL_PkeyFreeCtx(decodedKey);
    TestErrClear();
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_PROVIDER);
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPT_DECODE_DSA_TRADITIONAL_PRIKEY_INVALID_TC001
 * @title Validate traditional DSA private key ASN.1 boundaries
 * @expect Null arguments, an invalid array size, version, tag, truncation and trailing data are rejected.
 */
/* BEGIN_CASE */
void SDV_CRYPT_DECODE_DSA_TRADITIONAL_PRIKEY_INVALID_TC001(void)
{
#if !defined(HITLS_CRYPTO_DSA) || !defined(HITLS_CRYPTO_KEY_DECODE)
    SKIP_TEST();
#else
    uint8_t validDer[] = {
        0x30, 0x12,
        0x02, 0x01, 0x00,
        0x02, 0x01, 0x17,
        0x02, 0x01, 0x0B,
        0x02, 0x01, 0x02,
        0x02, 0x01, 0x04,
        0x02, 0x01, 0x02,
    };
    uint8_t invalidVersion[sizeof(validDer)] = {0};
    uint8_t invalidTag[sizeof(validDer)] = {0};
    uint8_t trailingData[sizeof(validDer) + 1] = {0};
    BSL_ASN1_Buffer asn1[CRYPT_DSA_TRAD_PRV_MAX] = {0};

    ASSERT_EQ(CRYPT_EAL_GetEncodeType("PRIKEY_DSA"), CRYPT_PRIKEY_DSA);
    ASSERT_EQ(CRYPT_DECODE_DsaPrikeyAsn1Buff(validDer, sizeof(validDer), asn1, CRYPT_DSA_TRAD_PRV_MAX),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_DECODE_DsaPrikeyAsn1Buff(NULL, sizeof(validDer), asn1, CRYPT_DSA_TRAD_PRV_MAX),
        CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_DECODE_DsaPrikeyAsn1Buff(validDer, sizeof(validDer), NULL, CRYPT_DSA_TRAD_PRV_MAX),
        CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_DECODE_DsaPrikeyAsn1Buff(validDer, sizeof(validDer), asn1, CRYPT_DSA_TRAD_PRV_MAX - 1),
        CRYPT_INVALID_ARG);

    (void)memcpy(invalidVersion, validDer, sizeof(validDer));
    invalidVersion[4] = 1;
    ASSERT_EQ(CRYPT_DECODE_DsaPrikeyAsn1Buff(invalidVersion, sizeof(invalidVersion), asn1,
        CRYPT_DSA_TRAD_PRV_MAX), CRYPT_DECODE_ASN1_BUFF_FAILED);

    (void)memcpy(invalidTag, validDer, sizeof(validDer));
    invalidTag[5] = BSL_ASN1_TAG_OCTETSTRING;
    ASSERT_NE(CRYPT_DECODE_DsaPrikeyAsn1Buff(invalidTag, sizeof(invalidTag), asn1,
        CRYPT_DSA_TRAD_PRV_MAX), CRYPT_SUCCESS);
    ASSERT_NE(CRYPT_DECODE_DsaPrikeyAsn1Buff(validDer, sizeof(validDer) - 1, asn1,
        CRYPT_DSA_TRAD_PRV_MAX), CRYPT_SUCCESS);

    (void)memcpy(trailingData, validDer, sizeof(validDer));
    trailingData[sizeof(validDer)] = 0;
    ASSERT_EQ(CRYPT_DECODE_DsaPrikeyAsn1Buff(trailingData, sizeof(trailingData), asn1,
        CRYPT_DSA_TRAD_PRV_MAX), CRYPT_DECODE_ASN1_BUFF_FAILED);

EXIT:
    TestErrClear();
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_CRYPTO_BSL_PEM_BYTESTOKEY_CROSS_TC001(int cipherId, int mdId, int count, Hex *salt, Hex *pwd, Hex *oKey, Hex *oIv)
{
#ifndef HITLS_BSL_PEM_ENCRYPTED
    (void)cipherId;
    (void)mdId;
    (void)count;
    (void)salt;
    (void)pwd;
    (void)oKey;
    (void)oIv;
    SKIP_TEST();
#endif
    uint8_t key[64] = {0};
    uint8_t iv[16] = {0};
    int32_t ret = 0;

    TestMemInit();

    /* Call CRYPT_EAL_BytesToKey to generate the key and IV. */
    BSL_Buffer saltBuf = {salt->x, salt->len};
    BSL_Buffer dataBuf = {pwd->x, pwd->len};
    BSL_Buffer ivBuf = {iv, sizeof(iv)};
    BSL_Buffer keyBuf = {key, sizeof(key)};
    ret = CRYPT_EAL_BytesToKey(cipherId, mdId, count, &saltBuf, &dataBuf, &ivBuf, &keyBuf);
    ASSERT_EQ(ret, CRYPT_SUCCESS);

    // Cross-check with OpenSSL test vectors
    ASSERT_TRUE(keyBuf.dataLen == oKey->len);
    ASSERT_TRUE(ivBuf.dataLen == oIv->len);
    ASSERT_TRUE(memcmp(key, oKey->x, keyBuf.dataLen) == 0);
    ASSERT_TRUE(memcmp(iv, oIv->x, ivBuf.dataLen) == 0);

    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_ASN1_PARSE_ECCPRIKEY_FILE_TC003(char *path, int fileType, Hex *pwd, Hex *asn1)
{
#ifndef HITLS_BSL_PEM_ENCRYPTED
    (void)path;
    (void)fileType;
    (void)pwd;
    (void)asn1;
    SKIP_TEST();
#else
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    BSL_Buffer pem = {0};
    BSL_Buffer der = {0};
    BSL_PEM_Symbol symbol = {0};
    const char *type = NULL;
    BSL_Buffer encodeAsn1 = {0};
    CRYPT_EAL_PkeyCtx *pkeyCtx = NULL;
    ASSERT_EQ(BSL_SAL_ReadFile(path, &pem.data, &pem.dataLen), BSL_SUCCESS);
    char *buf = (char *)pem.data;
    ASSERT_EQ(BSL_PEM_GetSymbolAndType(buf, pem.dataLen, &symbol, &type), BSL_SUCCESS);
    ASSERT_EQ(BSL_PEM_DecodeEncryptedPemToAsn1(&buf, &pem.dataLen, &symbol, &der.data, &der.dataLen,
        pwd->x, pwd->len, CRYPT_EAL_ParseEncryptedPem), BSL_SUCCESS);
    ASSERT_COMPARE("decrypted DER", der.data, der.dataLen, asn1->x, asn1->len);

    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_UNKNOWN, fileType, path, pwd->x, pwd->len, &pkeyCtx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(pkeyCtx, NULL, BSL_FORMAT_ASN1, fileType, &encodeAsn1), CRYPT_SUCCESS);
    ASSERT_COMPARE("asn1 compare.", encodeAsn1.data, encodeAsn1.dataLen, asn1->x, asn1->len);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_SAL_Free(pem.data);
    BSL_SAL_ClearFree(der.data, der.dataLen);
    CRYPT_EAL_PkeyFreeCtx(pkeyCtx);
    BSL_SAL_ClearFree(encodeAsn1.data, encodeAsn1.dataLen);
    BSL_GLOBAL_DeInit();
#endif
}
/* END_CASE */
