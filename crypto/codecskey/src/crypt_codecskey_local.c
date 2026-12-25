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

#include "hitls_build.h"
#ifdef HITLS_CRYPTO_CODECSKEY

#include <string.h>
#include <stddef.h>

#include "bsl_asn1_internal.h"
#include "bsl_bytes.h"
#include "bsl_params.h"
#include "bsl_err_internal.h"
#include "bsl_obj_internal.h"
#include "crypt_errno.h"
#include "crypt_types.h"
#include "crypt_algid.h"
#include "crypt_eal_kdf.h"
#include "crypt_eal_rand.h"
#include "crypt_eal_cipher.h"
#include "crypt_params_key.h"
#include "crypt_utils.h"
#include "crypt_codecskey.h"
#include "crypt_mlkem.h"
#include "crypt_hss.h"
#include "eal_pkey_local.h"
#include "crypt_codecskey_local.h"

#if defined(HITLS_CRYPTO_KEY_EPKI) && defined(HITLS_CRYPTO_KEY_ENCODE)
/**
 *  EncryptedPrivateKeyInfo ::= SEQUENCE {
 *      encryptionAlgorithm  EncryptionAlgorithmIdentifier,
 *      encryptedData        EncryptedData }
 *
 * https://datatracker.ietf.org/doc/html/rfc5208#autoid-6
*/
static BSL_ASN1_TemplateItem g_pk8EncPriKeyTempl[] = {
    {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 0},
        {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 1}, // EncryptionAlgorithmIdentifier
            {BSL_ASN1_TAG_OBJECT_ID, 0, 2},
            {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 2},
                {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, BSL_ASN1_FLAG_HEADERONLY, 3}, // derivation param
                {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 3}, // enc scheme
                    {BSL_ASN1_TAG_OBJECT_ID, 0, 4}, // alg
                    {BSL_ASN1_TAG_OCTETSTRING, 0, 4}, // iv
        {BSL_ASN1_TAG_OCTETSTRING, 0, 1}, // EncryptedData
};
#endif // HITLS_CRYPTO_KEY_EPKI && HITLS_CRYPTO_KEY_ENCODE

#if defined(HITLS_CRYPTO_RSA) && (defined(HITLS_CRYPTO_KEY_ENCODE) || defined(HITLS_CRYPTO_KEY_INFO))
int32_t CRYPT_EAL_GetRsaPssPara(CRYPT_EAL_PkeyCtx *key, CRYPT_RSA_PssPara *para, int32_t *padType)
{
    int32_t ret = CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_GET_RSA_PADDING, padType, sizeof(int32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (*padType != CRYPT_EMSA_PSS) {
        return CRYPT_SUCCESS;
    }
    ret = CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_GET_RSA_SALTLEN, &para->saltLen, sizeof(para->saltLen));
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    int32_t mdId;
    ret = CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_GET_RSA_MD, &mdId, sizeof(mdId));
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    para->mdId = mdId;
    int32_t mgfId;
    ret = CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_GET_RSA_MGF, &mgfId, sizeof(mgfId));
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    para->mgfId = mgfId;
    return ret;
}

int32_t CRYPT_EAL_InitRsaPrv(const CRYPT_EAL_PkeyCtx *ealPriKey, CRYPT_EAL_PkeyPrv *rsaPrv)
{
    uint32_t bnLen = CRYPT_EAL_PkeyGetKeyLen(ealPriKey);
    if (bnLen == 0) {
        return CRYPT_EAL_ALG_NOT_SUPPORT;
    }
    uint8_t *pri = (uint8_t *)BSL_SAL_Malloc(bnLen * 8); // 8 items
    if (pri == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    rsaPrv->id = CRYPT_PKEY_RSA;
    rsaPrv->key.rsaPrv.d = pri;
    rsaPrv->key.rsaPrv.n = pri + bnLen;
    rsaPrv->key.rsaPrv.p = pri + bnLen * 2; // 2nd buffer
    rsaPrv->key.rsaPrv.q = pri + bnLen * 3; // 3rd buffer
    rsaPrv->key.rsaPrv.dP = pri + bnLen * 4; // 4th buffer
    rsaPrv->key.rsaPrv.dQ = pri + bnLen * 5; // 5th buffer
    rsaPrv->key.rsaPrv.qInv = pri + bnLen * 6; // 6th buffer
    rsaPrv->key.rsaPrv.e = pri + bnLen * 7; // 7th buffer

    rsaPrv->key.rsaPrv.dLen = bnLen;
    rsaPrv->key.rsaPrv.nLen = bnLen;
    rsaPrv->key.rsaPrv.pLen = bnLen;
    rsaPrv->key.rsaPrv.qLen = bnLen;
    rsaPrv->key.rsaPrv.dPLen = bnLen;
    rsaPrv->key.rsaPrv.dQLen = bnLen;
    rsaPrv->key.rsaPrv.qInvLen = bnLen;
    rsaPrv->key.rsaPrv.eLen = bnLen;
    return CRYPT_SUCCESS;
}

void CRYPT_EAL_DeinitRsaPrv(CRYPT_EAL_PkeyPrv *rsaPrv)
{
    BSL_SAL_CleanseData(rsaPrv->key.rsaPrv.d, rsaPrv->key.rsaPrv.dLen);
    BSL_SAL_CleanseData(rsaPrv->key.rsaPrv.p, rsaPrv->key.rsaPrv.pLen);
    BSL_SAL_CleanseData(rsaPrv->key.rsaPrv.q, rsaPrv->key.rsaPrv.qLen);
    BSL_SAL_CleanseData(rsaPrv->key.rsaPrv.dP, rsaPrv->key.rsaPrv.dPLen);
    BSL_SAL_CleanseData(rsaPrv->key.rsaPrv.dQ, rsaPrv->key.rsaPrv.dQLen);
    BSL_SAL_CleanseData(rsaPrv->key.rsaPrv.qInv, rsaPrv->key.rsaPrv.qInvLen);
    BSL_SAL_FREE(rsaPrv->key.rsaPrv.d);
}
#endif // HITLS_CRYPTO_RSA

#ifdef HITLS_CRYPTO_KEY_DECODE
#ifdef HITLS_CRYPTO_RSA
static int32_t ProcRsaPssParam(BSL_ASN1_Buffer *rsaPssParam, CRYPT_EAL_PkeyCtx *ealPriKey)
{
    int32_t padType = CRYPT_EMSA_PSS;
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_SET_RSA_PADDING, &padType, sizeof(padType));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (rsaPssParam->buff == NULL) {
        return CRYPT_SUCCESS;
    }

    CRYPT_RSA_PssPara para;
    ret = CRYPT_EAL_ParseRsaPssAlgParam(rsaPssParam, &para);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    BSL_Param param[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &para.mdId, sizeof(para.mdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &para.mgfId, sizeof(para.mgfId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &para.saltLen, sizeof(para.saltLen), 0},
        BSL_PARAM_END
    };
    return CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_SET_RSA_EMSA_PSS, param, 0);
}

static int32_t SetRsaPubKey(const BSL_ASN1_Buffer *n, const BSL_ASN1_Buffer *e, CRYPT_EAL_PkeyCtx *ealPkey)
{
    CRYPT_EAL_PkeyPub rsaPub = {
        .id = CRYPT_PKEY_RSA, .key.rsaPub = {.n = n->buff, .nLen = n->len, .e = e->buff, .eLen = e->len}};
    return CRYPT_EAL_PkeySetPub(ealPkey, &rsaPub);
}

int32_t ParseRsaPubkeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, uint8_t *buff, uint32_t buffLen,
    BSL_ASN1_Buffer *param, CRYPT_EAL_PkeyCtx **ealPubKey, BslCid cid)
{
    // decode n and e
    BSL_ASN1_Buffer pubAsn1[CRYPT_RSA_PUB_E_IDX + 1] = {0};
    int32_t ret = CRYPT_DECODE_RsaPubkeyAsn1Buff(buff, buffLen, pubAsn1, CRYPT_RSA_PUB_E_IDX + 1);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    ret = SetRsaPubKey(pubAsn1 + CRYPT_RSA_PUB_N_IDX, pubAsn1 + CRYPT_RSA_PUB_E_IDX, pctx);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    if (cid != BSL_CID_RSASSAPSS) {
        *ealPubKey = pctx;
        return CRYPT_SUCCESS;
    }

    ret = ProcRsaPssParam(param, pctx);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    *ealPubKey = pctx;
    return ret;
}

static int32_t ProcEalRsaPrivKey(const BSL_ASN1_Buffer *asn1, CRYPT_EAL_PkeyCtx *ealPkey)
{
    CRYPT_EAL_PkeyPrv rsaPrv = {0};
    rsaPrv.id = CRYPT_PKEY_RSA;
    rsaPrv.key.rsaPrv.d = asn1[CRYPT_RSA_PRV_D_IDX].buff;
    rsaPrv.key.rsaPrv.dLen = asn1[CRYPT_RSA_PRV_D_IDX].len;
    rsaPrv.key.rsaPrv.n = asn1[CRYPT_RSA_PRV_N_IDX].buff;
    rsaPrv.key.rsaPrv.nLen = asn1[CRYPT_RSA_PRV_N_IDX].len;
    rsaPrv.key.rsaPrv.e = asn1[CRYPT_RSA_PRV_E_IDX].buff;
    rsaPrv.key.rsaPrv.eLen = asn1[CRYPT_RSA_PRV_E_IDX].len;
    rsaPrv.key.rsaPrv.p = asn1[CRYPT_RSA_PRV_P_IDX].buff;
    rsaPrv.key.rsaPrv.pLen = asn1[CRYPT_RSA_PRV_P_IDX].len;
    rsaPrv.key.rsaPrv.q = asn1[CRYPT_RSA_PRV_Q_IDX].buff;
    rsaPrv.key.rsaPrv.qLen = asn1[CRYPT_RSA_PRV_Q_IDX].len;
    rsaPrv.key.rsaPrv.dP = asn1[CRYPT_RSA_PRV_DP_IDX].buff;
    rsaPrv.key.rsaPrv.dPLen = asn1[CRYPT_RSA_PRV_DP_IDX].len;
    rsaPrv.key.rsaPrv.dQ = asn1[CRYPT_RSA_PRV_DQ_IDX].buff;
    rsaPrv.key.rsaPrv.dQLen = asn1[CRYPT_RSA_PRV_DQ_IDX].len;
    rsaPrv.key.rsaPrv.qInv = asn1[CRYPT_RSA_PRV_QINV_IDX].buff;
    rsaPrv.key.rsaPrv.qInvLen = asn1[CRYPT_RSA_PRV_QINV_IDX].len;

    return CRYPT_EAL_PkeySetPrv(ealPkey, &rsaPrv);
}

static int32_t ProcEalRsaKeyPair(uint8_t *buff, uint32_t buffLen, CRYPT_EAL_PkeyCtx *ealPkey)
{
    // decode n and e
    BSL_ASN1_Buffer asn1[CRYPT_RSA_PRV_OTHER_PRIME_IDX + 1] = {0};
    int32_t ret = CRYPT_DECODE_RsaPrikeyAsn1Buff(buff, buffLen, asn1, CRYPT_RSA_PRV_OTHER_PRIME_IDX + 1);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    CRYPT_CODECSKEY_NormalizeRsaPrvCrtParams(asn1);

    ret = ProcEalRsaPrivKey(asn1, ealPkey);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    return SetRsaPubKey(asn1 + CRYPT_RSA_PRV_N_IDX, asn1 + CRYPT_RSA_PRV_E_IDX, ealPkey);
}

int32_t ParseRsaPrikeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, uint8_t *buff, uint32_t buffLen,
    BSL_ASN1_Buffer *rsaPssParam, BslCid cid, CRYPT_EAL_PkeyCtx **ealPriKey)
{
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }

    int32_t ret = ProcEalRsaKeyPair(buff, buffLen, pctx);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (cid != BSL_CID_RSASSAPSS) {
        *ealPriKey = pctx;
        return CRYPT_SUCCESS;
    }

    ret = ProcRsaPssParam(rsaPssParam, pctx);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }
    *ealPriKey = pctx;
    return ret;
}
#endif

#if defined(HITLS_CRYPTO_DSA) || defined(HITLS_CRYPTO_DH)
static int32_t EncodeKeyParamAsn1BuffInner(CRYPT_EAL_PkeyCtx *pctx, int32_t opt, int32_t keyType, void *getFunc,
    uint8_t **key, uint32_t *keyLen)
{
    uint8_t *tmpKey = NULL;
    uint32_t tmpLen;
    BSL_Param rawKey[] = {{keyType, 0, NULL, 0, 0}, BSL_PARAM_END};
    int32_t ret = CRYPT_EAL_PkeyCtrl(pctx, opt, &tmpLen, sizeof(tmpLen));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    tmpKey = (uint8_t *)BSL_SAL_Calloc(tmpLen, 1);
    if (tmpKey == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    rawKey[0].value = tmpKey;
    rawKey[0].valueLen = tmpLen;
    int32_t (*getKeyFunc)(const CRYPT_EAL_PkeyCtx *pkey, BSL_Param *param) = getFunc;
    ret = getKeyFunc(pctx, rawKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_Free(tmpKey);
        return ret;
    }
    *key = tmpKey;
    *keyLen = tmpLen;
    return CRYPT_SUCCESS;
}

static int32_t SetDsaDhKeyPair(CRYPT_EAL_PkeyCtx *pkey, CRYPT_PKEY_AlgId algId, bool isPriv, uint8_t *buff,
    uint32_t buffLen)
{
    int32_t ret;
    int32_t pubKeyTag;
    int32_t prvKeyTag;
    if (algId == CRYPT_PKEY_DSA) {
        pubKeyTag = CRYPT_PARAM_DSA_PUBKEY;
        prvKeyTag = CRYPT_PARAM_DSA_PRVKEY;
    } else {
        pubKeyTag = CRYPT_PARAM_DH_PUBKEY;
        prvKeyTag = CRYPT_PARAM_DH_PRVKEY;
    }
    BSL_Param rawKey[] = {{pubKeyTag, BSL_PARAM_TYPE_OCTETS, buff, buffLen, 0}, BSL_PARAM_END};
    if (isPriv != 0) {
        rawKey[0].key = prvKeyTag;
        ret = CRYPT_EAL_PkeySetPrvEx(pkey, rawKey);
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
        }
        return ret;
    }
    ret = CRYPT_EAL_PkeySetPubEx(pkey, rawKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
    }
    return ret;
}
#endif

#ifdef HITLS_CRYPTO_DSA
int32_t ParseDsaPrikeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, uint8_t *buff, uint32_t buffLen,
    CRYPT_EAL_PkeyCtx **ealPriKey)
{
    BSL_ASN1_Buffer asn1[CRYPT_DSA_TRAD_PRV_MAX] = {0};
    int32_t ret = CRYPT_DECODE_DsaPrikeyAsn1Buff(buff, buffLen, asn1, CRYPT_DSA_TRAD_PRV_MAX);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_DSA,
        CRYPT_EAL_PKEY_UNKNOWN_OPERATE, attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    CRYPT_EAL_PkeyPara keyparam = {0};
    keyparam.id = CRYPT_PKEY_DSA;
    keyparam.para.dsaPara.p = asn1[CRYPT_DSA_TRAD_PRV_P_IDX].buff;
    keyparam.para.dsaPara.pLen = asn1[CRYPT_DSA_TRAD_PRV_P_IDX].len;
    keyparam.para.dsaPara.q = asn1[CRYPT_DSA_TRAD_PRV_Q_IDX].buff;
    keyparam.para.dsaPara.qLen = asn1[CRYPT_DSA_TRAD_PRV_Q_IDX].len;
    keyparam.para.dsaPara.g = asn1[CRYPT_DSA_TRAD_PRV_G_IDX].buff;
    keyparam.para.dsaPara.gLen = asn1[CRYPT_DSA_TRAD_PRV_G_IDX].len;
    ret = CRYPT_EAL_PkeySetPara(pctx, &keyparam);
    if (ret == CRYPT_SUCCESS) {
        ret = SetDsaDhKeyPair(pctx, CRYPT_PKEY_DSA, false, asn1[CRYPT_DSA_TRAD_PRV_PUBKEY_IDX].buff,
            asn1[CRYPT_DSA_TRAD_PRV_PUBKEY_IDX].len);
    }
    if (ret == CRYPT_SUCCESS) {
        ret = SetDsaDhKeyPair(pctx, CRYPT_PKEY_DSA, true, asn1[CRYPT_DSA_TRAD_PRV_PRIKEY_IDX].buff,
            asn1[CRYPT_DSA_TRAD_PRV_PRIKEY_IDX].len);
    }
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *ealPriKey = pctx;
    return CRYPT_SUCCESS;
}

int32_t ParseDsaKeyParamAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, bool isPriv, uint8_t *buff,
    uint32_t buffLen, BSL_ASN1_Buffer *pk8AlgoParam, CRYPT_EAL_PkeyCtx **pkey)
{
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_DSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    uint8_t *tmpBuff = pk8AlgoParam->buff;
    uint32_t tmpBuffLen = pk8AlgoParam->len;
    BSL_ASN1_Buffer asn1[CRYPT_DSA_PRV_G_IDX + 1] = {0};
    int32_t ret = CRYPT_DECODE_DsaKeyParamAsn1Buff(tmpBuff, tmpBuffLen, asn1, CRYPT_DSA_PRV_G_IDX + 1);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }
    CRYPT_EAL_PkeyPara keyparam = {0};
    keyparam.id = CRYPT_PKEY_DSA;
    keyparam.para.dsaPara.p = asn1[CRYPT_DSA_PRV_P_IDX].buff;
    keyparam.para.dsaPara.q = asn1[CRYPT_DSA_PRV_Q_IDX].buff;
    keyparam.para.dsaPara.g = asn1[CRYPT_DSA_PRV_G_IDX].buff;
    keyparam.para.dsaPara.pLen = asn1[CRYPT_DSA_PRV_P_IDX].len;
    keyparam.para.dsaPara.qLen = asn1[CRYPT_DSA_PRV_Q_IDX].len;
    keyparam.para.dsaPara.gLen = asn1[CRYPT_DSA_PRV_G_IDX].len;
    ret = CRYPT_EAL_PkeySetPara(pctx, &keyparam);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }

    BSL_ASN1_TemplateItem templItem = {BSL_ASN1_TAG_INTEGER, 0, 0};
    BSL_ASN1_Template templ = {&templItem, 1};
    ret = BSL_ASN1_DecodeTemplate(&templ, NULL, &buff, &buffLen, asn1, 1);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }
    ret = SetDsaDhKeyPair(pctx, CRYPT_PKEY_DSA, isPriv, asn1[0].buff, asn1[0].len);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }
    *pkey = pctx;
    return CRYPT_SUCCESS;
}

static int32_t EncodeDsaKeySetParam(CRYPT_EAL_PkeyCtx *pctx, uint8_t *key, uint32_t keyLen,
    BSL_ASN1_Buffer *pk8AlgoParam, BSL_Buffer *encode)
{
    BSL_Buffer encodedKey = {0};
    BSL_ASN1_Buffer asn1[CRYPT_DSA_PRV_G_IDX + 1] = {0};
    asn1[0].tag = BSL_ASN1_TAG_INTEGER;
    asn1[0].len = keyLen;
    asn1[0].buff = key;
    BSL_ASN1_TemplateItem templItem = {BSL_ASN1_TAG_INTEGER, 0, 0};
    BSL_ASN1_Template templ = {&templItem, 1};
    int32_t ret = BSL_ASN1_EncodeTemplate(&templ, asn1, 1, &encodedKey.data, &encodedKey.dataLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    CRYPT_EAL_PkeyPara keyparam = {0};
    keyparam.id = CRYPT_PKEY_DSA;
    uint32_t byteLen = CRYPT_EAL_PkeyGetKeyLen(pctx);
    if (byteLen == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_KEY);
        BSL_SAL_ClearFree(encodedKey.data, encodedKey.dataLen);
        return CRYPT_INVALID_KEY;
    }
    keyparam.para.dsaPara.p = (uint8_t *)BSL_SAL_Calloc(byteLen * 3, 1);
    if (keyparam.para.dsaPara.p == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        BSL_SAL_ClearFree(encodedKey.data, encodedKey.dataLen);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    keyparam.para.dsaPara.q = keyparam.para.dsaPara.p + byteLen;
    keyparam.para.dsaPara.g = keyparam.para.dsaPara.q + byteLen;
    keyparam.para.dsaPara.pLen = byteLen;
    keyparam.para.dsaPara.qLen = byteLen;
    keyparam.para.dsaPara.gLen = byteLen;
    ret = CRYPT_EAL_PkeyGetPara(pctx, &keyparam);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_ClearFree(encodedKey.data, encodedKey.dataLen);
        BSL_SAL_Free(keyparam.para.dsaPara.p);
        return ret;
    }
    asn1[CRYPT_DSA_PRV_P_IDX].tag = BSL_ASN1_TAG_INTEGER;
    asn1[CRYPT_DSA_PRV_Q_IDX].tag = BSL_ASN1_TAG_INTEGER;
    asn1[CRYPT_DSA_PRV_G_IDX].tag = BSL_ASN1_TAG_INTEGER;
    asn1[CRYPT_DSA_PRV_P_IDX].buff = keyparam.para.dsaPara.p;
    asn1[CRYPT_DSA_PRV_Q_IDX].buff = keyparam.para.dsaPara.q;
    asn1[CRYPT_DSA_PRV_G_IDX].buff = keyparam.para.dsaPara.g;
    asn1[CRYPT_DSA_PRV_P_IDX].len = keyparam.para.dsaPara.pLen;
    asn1[CRYPT_DSA_PRV_Q_IDX].len = keyparam.para.dsaPara.qLen;
    asn1[CRYPT_DSA_PRV_G_IDX].len = keyparam.para.dsaPara.gLen;
    BSL_Buffer paramEncode = {0};
    ret = CRYPT_ENCODE_DsaKeyParamAsn1Buff(asn1, CRYPT_DSA_PRV_G_IDX + 1, &paramEncode);
    BSL_SAL_Free(keyparam.para.dsaPara.p);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_ClearFree(encodedKey.data, encodedKey.dataLen);
        return ret;
    }
    pk8AlgoParam->tag = BSL_ASN1_TAG_SEQUENCE | BSL_ASN1_TAG_CONSTRUCTED;
    pk8AlgoParam->buff = paramEncode.data;
    pk8AlgoParam->len = paramEncode.dataLen;
    encode->data = encodedKey.data;
    encode->dataLen = encodedKey.dataLen;
    return ret;
}

int32_t EncodeDsaKeyParamAsn1Buff(CRYPT_EAL_PkeyCtx *pctx, bool isPriv, BSL_ASN1_Buffer *pk8AlgoParam,
    BSL_Buffer *encode)
{
    uint8_t *key = NULL;
    uint32_t keyLen;
    int32_t opt = CRYPT_CTRL_GET_PRVKEY_LEN;
    int32_t keyType = CRYPT_PARAM_DSA_PRVKEY;
    int32_t (*getFunc)(const CRYPT_EAL_PkeyCtx *pkey, BSL_Param *param) = CRYPT_EAL_PkeyGetPrvEx;
    if (isPriv == 0) {
        opt = CRYPT_CTRL_GET_PUBKEY_LEN;
        keyType = CRYPT_PARAM_DSA_PUBKEY;
        getFunc = CRYPT_EAL_PkeyGetPubEx;
    }
    int32_t ret = EncodeKeyParamAsn1BuffInner(pctx, opt, keyType, getFunc, &key, &keyLen);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = EncodeDsaKeySetParam(pctx, key, keyLen, pk8AlgoParam, encode);
    BSL_SAL_ClearFree(key, keyLen);
    return ret;
}

static int32_t EncodeDsaPk8PrikeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPriKey,
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo)
{
    BSL_Buffer privateKey = {0};
    int32_t ret = EncodeDsaKeyParamAsn1Buff(ealPriKey, true, &pk8PrikeyInfo->keyParam, &privateKey);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    pk8PrikeyInfo->pkeyRawKey = privateKey.data;
    pk8PrikeyInfo->pkeyRawKeyLen = privateKey.dataLen;
    pk8PrikeyInfo->keyType = (BslCid)CRYPT_PKEY_DSA;
    return CRYPT_SUCCESS;
}
#endif

#ifdef HITLS_CRYPTO_DH
int32_t ParseDhKeyParamAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, bool isPriv, uint8_t *buff,
    uint32_t buffLen, BSL_ASN1_Buffer *pk8AlgoParam, CRYPT_EAL_PkeyCtx **pkey)
{
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_DH, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    uint8_t *tmpBuff = pk8AlgoParam->buff;
    uint32_t tmpBuffLen = pk8AlgoParam->len;
    BSL_ASN1_Buffer asn1[CRYPT_DH_PRV_Q_IDX + 1] = {0};
    int32_t ret = CRYPT_DECODE_DsaKeyParamAsn1Buff(tmpBuff, tmpBuffLen, asn1, CRYPT_DH_PRV_Q_IDX + 1);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }
    CRYPT_EAL_PkeyPara keyparam = {0};
    keyparam.id = CRYPT_PKEY_DH;
    keyparam.para.dhPara.p = asn1[CRYPT_DH_PRV_P_IDX].buff;
    keyparam.para.dhPara.g = asn1[CRYPT_DH_PRV_G_IDX].buff;
    keyparam.para.dhPara.q = asn1[CRYPT_DH_PRV_Q_IDX].buff;
    keyparam.para.dhPara.pLen = asn1[CRYPT_DH_PRV_P_IDX].len;
    keyparam.para.dhPara.gLen = asn1[CRYPT_DH_PRV_G_IDX].len;
    keyparam.para.dhPara.qLen = asn1[CRYPT_DH_PRV_Q_IDX].len;
    ret = CRYPT_EAL_PkeySetPara(pctx, &keyparam);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }

    BSL_ASN1_TemplateItem templItem = {BSL_ASN1_TAG_INTEGER, 0, 0};
    BSL_ASN1_Template templ = {&templItem, 1};
    ret = BSL_ASN1_DecodeTemplate(&templ, NULL, &buff, &buffLen, asn1, 1);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }
    ret = SetDsaDhKeyPair(pctx, CRYPT_PKEY_DH, isPriv, asn1[0].buff, asn1[0].len);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }
    *pkey = pctx;
    return CRYPT_SUCCESS;
}

static int32_t EncodeDhKeySetParam(CRYPT_EAL_PkeyCtx *pctx, uint8_t *key, uint32_t keyLen,
    BSL_ASN1_Buffer *pk8AlgoParam, BSL_Buffer *encode)
{
    BSL_Buffer encodedKey = {0};
    BSL_ASN1_Buffer asn1[CRYPT_DH_PRV_Q_IDX + 1] = {0};
    asn1[0].tag = BSL_ASN1_TAG_INTEGER;
    asn1[0].len = keyLen;
    asn1[0].buff = key;
    BSL_ASN1_TemplateItem templItem = {BSL_ASN1_TAG_INTEGER, 0, 0};
    BSL_ASN1_Template templ = {&templItem, 1};
    int32_t ret = BSL_ASN1_EncodeTemplate(&templ, asn1, 1, &encodedKey.data, &encodedKey.dataLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    CRYPT_EAL_PkeyPara keyparam = {0};
    keyparam.id = CRYPT_PKEY_DH;
    uint32_t byteLen = CRYPT_EAL_PkeyGetKeyLen(pctx);
    if (byteLen == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_KEY);
        BSL_SAL_ClearFree(encodedKey.data, encodedKey.dataLen);
        return CRYPT_INVALID_KEY;
    }
    keyparam.para.dhPara.p = (uint8_t *)BSL_SAL_Calloc(byteLen * 3, 1);
    if (keyparam.para.dhPara.p == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        BSL_SAL_ClearFree(encodedKey.data, encodedKey.dataLen);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    keyparam.para.dhPara.g = keyparam.para.dhPara.p + byteLen;
    keyparam.para.dhPara.q = keyparam.para.dhPara.g + byteLen;
    keyparam.para.dhPara.pLen = byteLen;
    keyparam.para.dhPara.gLen = byteLen;
    keyparam.para.dhPara.qLen = byteLen;
    ret = CRYPT_EAL_PkeyGetPara(pctx, &keyparam);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_ClearFree(encodedKey.data, encodedKey.dataLen);
        BSL_SAL_Free(keyparam.para.dhPara.p);
        return ret;
    }
    asn1[CRYPT_DH_PRV_P_IDX].tag = BSL_ASN1_TAG_INTEGER;
    asn1[CRYPT_DH_PRV_G_IDX].tag = BSL_ASN1_TAG_INTEGER;
    asn1[CRYPT_DH_PRV_Q_IDX].tag = BSL_ASN1_TAG_INTEGER;
    asn1[CRYPT_DH_PRV_P_IDX].buff = keyparam.para.dhPara.p;
    asn1[CRYPT_DH_PRV_G_IDX].buff = keyparam.para.dhPara.g;
    asn1[CRYPT_DH_PRV_Q_IDX].buff = keyparam.para.dhPara.q;
    asn1[CRYPT_DH_PRV_P_IDX].len = keyparam.para.dhPara.pLen;
    asn1[CRYPT_DH_PRV_G_IDX].len = keyparam.para.dhPara.gLen;
    asn1[CRYPT_DH_PRV_Q_IDX].len = keyparam.para.dhPara.qLen;
    BSL_Buffer paramEncode = {0};
    ret = CRYPT_ENCODE_DsaKeyParamAsn1Buff(asn1, CRYPT_DH_PRV_Q_IDX + 1, &paramEncode);
    BSL_SAL_Free(keyparam.para.dhPara.p);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_ClearFree(encodedKey.data, encodedKey.dataLen);
        return ret;
    }
    pk8AlgoParam->tag = BSL_ASN1_TAG_SEQUENCE | BSL_ASN1_TAG_CONSTRUCTED;
    pk8AlgoParam->buff = paramEncode.data;
    pk8AlgoParam->len = paramEncode.dataLen;
    encode->data = encodedKey.data;
    encode->dataLen = encodedKey.dataLen;
    return ret;
}

int32_t EncodeDhKeyParamAsn1Buff(CRYPT_EAL_PkeyCtx *pctx, bool isPriv, BSL_ASN1_Buffer *pk8AlgoParam,
    BSL_Buffer *encode)
{
    uint8_t *key = NULL;
    uint32_t keyLen;
    int32_t opt = CRYPT_CTRL_GET_PRVKEY_LEN;
    int32_t keyType = CRYPT_PARAM_DH_PRVKEY;
    int32_t (*getFunc)(const CRYPT_EAL_PkeyCtx *pkey, BSL_Param *param) = CRYPT_EAL_PkeyGetPrvEx;
    if (isPriv == 0) {
        opt = CRYPT_CTRL_GET_PUBKEY_LEN;
        keyType = CRYPT_PARAM_DH_PUBKEY;
        getFunc = CRYPT_EAL_PkeyGetPubEx;
    }
    int32_t ret = EncodeKeyParamAsn1BuffInner(pctx, opt, keyType, getFunc, &key, &keyLen);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = EncodeDhKeySetParam(pctx, key, keyLen, pk8AlgoParam, encode);
    BSL_SAL_ClearFree(key, keyLen);
    return ret;
}

static int32_t EncodeDhPk8PrikeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPriKey, CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo)
{
    BSL_Buffer privateKey = {0};
    int32_t ret = EncodeDhKeyParamAsn1Buff(ealPriKey, true, &pk8PrikeyInfo->keyParam, &privateKey);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    pk8PrikeyInfo->pkeyRawKey = privateKey.data;
    pk8PrikeyInfo->pkeyRawKeyLen = privateKey.dataLen;
    pk8PrikeyInfo->keyType = (BslCid)CRYPT_PKEY_DH;
    return CRYPT_SUCCESS;
}
#endif

#if defined(HITLS_CRYPTO_ECDSA) || defined(HITLS_CRYPTO_SM2)
static int32_t EccEalKeyNew(CRYPT_EAL_LibCtx *libctx, const char *attrName, BSL_ASN1_Buffer *ecParamOid, int32_t *alg,
    CRYPT_EAL_PkeyCtx **ealKey)
{
    int32_t algId;
    CRYPT_PKEY_ParaId paraId = (CRYPT_PKEY_ParaId)BSL_OBJ_GetCidFromOidBuff(ecParamOid->buff, ecParamOid->len);
    if (paraId == CRYPT_ECC_SM2) {
        algId = CRYPT_PKEY_SM2;
    } else if (IsEcdsaEcParaId(paraId)) {
        algId = CRYPT_PKEY_ECDSA;
    } else { // scenario ecdh is not considered, and it will be improved in the future
        return CRYPT_DECODE_UNKNOWN_OID;
    }
    CRYPT_EAL_PkeyCtx *key = CRYPT_EAL_ProviderPkeyNewCtx(libctx, algId, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, attrName);
    if (key == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
#ifdef HITLS_CRYPTO_ECDSA
    if (paraId != CRYPT_ECC_SM2) {
        int32_t ret = CRYPT_EAL_PkeySetParaById(key, paraId);
        if (ret != CRYPT_SUCCESS) {
            CRYPT_EAL_PkeyFreeCtx(key);
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    }
#endif
    *ealKey = key;
    *alg = algId;
    return CRYPT_SUCCESS;
}

static int32_t ParseEccPubkeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, BSL_ASN1_BitString *bitPubkey,
    BSL_ASN1_Buffer *ecParamOid, CRYPT_EAL_PkeyCtx **ealPubKey)
{
    int32_t algId;
    CRYPT_EAL_PkeyCtx *pctx = NULL;
    int32_t ret = EccEalKeyNew(libctx, attrName, ecParamOid, &algId, &pctx);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    CRYPT_EAL_PkeyPub pub = {.id = algId, .key.eccPub = {.data = bitPubkey->buff, .len = bitPubkey->len}};
    ret = CRYPT_EAL_PkeySetPub(pctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *ealPubKey = pctx;
    return ret;
}

static int32_t ParseEccPrikeyAsn1(CRYPT_EAL_LibCtx *libctx, const char *attrName, BSL_ASN1_Buffer *encode,
    BSL_ASN1_Buffer *pk8AlgoParam, CRYPT_EAL_PkeyCtx **ealPriKey)
{
    BSL_ASN1_Buffer *prikey = &encode[CRYPT_ECPRIKEY_PRIKEY_IDX]; // the ECC OID
    BSL_ASN1_Buffer *ecParamOid = &encode[CRYPT_ECPRIKEY_PARAM_IDX]; // the parameters OID
    BSL_ASN1_Buffer *pubkey = &encode[CRYPT_ECPRIKEY_PUBKEY_IDX]; // the ECC OID
    BSL_ASN1_Buffer *param = pk8AlgoParam;
    if (ecParamOid->len != 0) {
        // has a valid Algorithm param
        param = ecParamOid;
    } else {
        if (param == NULL) {
            BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
            return CRYPT_NULL_INPUT;
        }
        if (param->len == 0) {
            BSL_ERR_PUSH_ERROR(CRYPT_DECODE_PKCS8_INVALID_ALGO_PARAM);
            return CRYPT_DECODE_PKCS8_INVALID_ALGO_PARAM;
        }
    }
    int32_t algId;
    CRYPT_EAL_PkeyCtx *pctx = NULL;
    int32_t ret = EccEalKeyNew(libctx, attrName, param, &algId, &pctx); // Changed ecParamOid to param
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    CRYPT_EAL_PkeyPrv prv = {.id = algId, .key.eccPrv = {.data = prikey->buff, .len = prikey->len}};
    ret = CRYPT_EAL_PkeySetPrv(pctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }
    if (pubkey->len > 0) {
        // the tag of public key is BSL_ASN1_TAG_BITSTRING, 1 denote unusedBits
        CRYPT_EAL_PkeyPub pub = {.id = algId, .key.eccPub = {.data = pubkey->buff + 1, .len = pubkey->len - 1}};
        ret = CRYPT_EAL_PkeySetPub(pctx, &pub);
    } else {
        uint32_t flag = CRYPT_ECC_PRIKEY_NO_PUBKEY;
        ret = CRYPT_EAL_PkeyCtrl(pctx, CRYPT_CTRL_SET_FLAG, &flag, sizeof(flag));
        if (ret == CRYPT_SUCCESS) {
            ret = CRYPT_EAL_PkeyCtrl(pctx, CRYPT_CTRL_GEN_ECC_PUBLICKEY, NULL, 0);
        }
    }
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }
    *ealPriKey = pctx;
    return ret;
}

int32_t ParseEccPrikeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, uint8_t *buff, uint32_t buffLen,
    BSL_ASN1_Buffer *pk8AlgoParam, CRYPT_EAL_PkeyCtx **ealPriKey)
{
    BSL_ASN1_Buffer asn1[CRYPT_ECPRIKEY_PUBKEY_IDX + 1] = {0};
    int32_t ret = CRYPT_DECODE_PrikeyAsn1Buff(buff, buffLen, asn1, CRYPT_ECPRIKEY_PUBKEY_IDX + 1);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    return ParseEccPrikeyAsn1(libctx, attrName, asn1, pk8AlgoParam, ealPriKey);
}
#endif // HITLS_CRYPTO_ECDSA || HITLS_CRYPTO_SM2

#if defined(HITLS_CRYPTO_ED25519) || defined(HITLS_CRYPTO_X25519)
static int32_t ParseCurve25519PrikeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, uint8_t *buff,
    uint32_t buffLen, CRYPT_EAL_PkeyCtx **ealPriKey, int32_t algId)
{
    uint8_t *tmpBuff = buff;
    uint32_t tmpBuffLen = buffLen;
    uint32_t valLen = 0;

    int32_t ret = BSL_ASN1_DecodeTagLen(BSL_ASN1_TAG_OCTETSTRING, &tmpBuff, &tmpBuffLen, &valLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    // RFC8410 inner CurvePrivateKey must consume the entire outer PrivateKey OCTET STRING.
    if (valLen != tmpBuffLen) {
        BSL_ERR_PUSH_ERROR(CRYPT_DECODE_ASN1_BUFF_FAILED);
        return CRYPT_DECODE_ASN1_BUFF_FAILED;
    }

    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, algId, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    CRYPT_EAL_PkeyPrv prv = {.id = algId, .key.curve25519Prv = {.data = tmpBuff, .len = tmpBuffLen}};
    ret = CRYPT_EAL_PkeySetPrv(pctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *ealPriKey = pctx;
    return CRYPT_SUCCESS;
}

static int32_t ParseCurve25519PubkeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, uint8_t *buff,
    uint32_t buffLen, CRYPT_EAL_PkeyCtx **ealPubKey, int32_t algId)
{
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, algId, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    CRYPT_EAL_PkeyPub pub = {.id = algId, .key.curve25519Pub = {.data = buff, .len = buffLen}};
    int32_t ret = CRYPT_EAL_PkeySetPub(pctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *ealPubKey = pctx;
    return ret;
}
#endif // HITLS_CRYPTO_ED25519 || HITLS_CRYPTO_X25519

#ifdef HITLS_CRYPTO_MLDSA
static int32_t ParseMldsaPubkeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName,
    const BSL_ASN1_BitString *pubKey, BslCid cid, CRYPT_EAL_PkeyCtx **ealPubKey)
{
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_ML_DSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = CRYPT_EAL_PkeySetParaById(pctx, (uint32_t)cid);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }
    CRYPT_EAL_PkeyPub pub = {.id = CRYPT_PKEY_ML_DSA, .key.mldsaPub = {.data = pubKey->buff, .len = pubKey->len}};
    ret = CRYPT_EAL_PkeySetPub(pctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *ealPubKey = pctx;
    return ret;
}

static int32_t MldsaCheckOneAsymPubKey(const BSL_ASN1_BitString *publicKey, CRYPT_EAL_PkeyCtx *pctx)
{
    uint32_t publicKeyLen = 0;
    int32_t ret = CRYPT_EAL_PkeyCtrl(pctx, CRYPT_CTRL_GET_PUBKEY_LEN, &publicKeyLen,
        sizeof(publicKeyLen));
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (publicKeyLen != publicKey->len) {
        BSL_ERR_PUSH_ERROR(CRYPT_MLDSA_PAIRWISE_CHECK_FAIL);
        return CRYPT_MLDSA_PAIRWISE_CHECK_FAIL;
    }
    uint8_t *pub = BSL_SAL_Malloc(publicKeyLen);
    if (pub == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    BSL_Param publicKeyParam[2] = {
        {CRYPT_PARAM_ML_DSA_PUBKEY, BSL_PARAM_TYPE_OCTETS, pub, publicKeyLen, 0},
        BSL_PARAM_END,
    };
    ret = CRYPT_EAL_PkeyGetPubEx(pctx, publicKeyParam);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(pub);
        return ret;
    }
    if (memcmp(publicKey->buff, pub, publicKeyLen) != 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_MLDSA_PAIRWISE_CHECK_FAIL);
        ret = CRYPT_MLDSA_PAIRWISE_CHECK_FAIL;
    }
    BSL_SAL_Free(pub);
    return ret;
}

static int32_t ParseMldsaPrikeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName,
    const CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo, CRYPT_EAL_PkeyCtx **ealPrikey)
{
    uint8_t *tmpBuff = pk8PrikeyInfo->pkeyRawKey;
    uint32_t tmpBuffLen = pk8PrikeyInfo->pkeyRawKeyLen;
    BSL_ASN1_Buffer asn1[CRYPT_ML_DSA_PRVKEY_IDX + 1] = {0};
    int32_t ret = CRYPT_DECODE_MldsaPrikeyAsn1Buff(tmpBuff, tmpBuffLen, asn1, CRYPT_ML_DSA_PRVKEY_IDX + 1);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint8_t *prvKeyBuff = asn1[CRYPT_ML_DSA_PRVKEY_IDX].buff;
    uint32_t prvKeyBuffLen = asn1[CRYPT_ML_DSA_PRVKEY_IDX].len;
    uint8_t *seedBuff = asn1[CRYPT_ML_DSA_PRVKEY_SEED_IDX].buff;
    uint32_t seedBuffLen = asn1[CRYPT_ML_DSA_PRVKEY_SEED_IDX].len;
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_ML_DSA, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    ret = CRYPT_EAL_PkeySetParaById(pctx, (uint32_t)pk8PrikeyInfo->keyType);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    BSL_Param priParam[3] = {
        {CRYPT_PARAM_ML_DSA_PRVKEY, BSL_PARAM_TYPE_OCTETS, prvKeyBuff, prvKeyBuffLen, 0},
        {CRYPT_PARAM_ML_DSA_PRVKEY_SEED, BSL_PARAM_TYPE_OCTETS, seedBuff, seedBuffLen, 0},
        BSL_PARAM_END
    };
    ret = CRYPT_EAL_PkeySetPrvEx(pctx, priParam);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (pk8PrikeyInfo->publicKey.buff != NULL) {
        ret = MldsaCheckOneAsymPubKey(&pk8PrikeyInfo->publicKey, pctx);
        if (ret != CRYPT_SUCCESS) {
            CRYPT_EAL_PkeyFreeCtx(pctx);
            return ret;
        }
    }
    *ealPrikey = pctx;
    return CRYPT_SUCCESS;
}
#endif

#ifdef HITLS_CRYPTO_MLKEM
static int32_t ParseMlKemPubkeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, uint8_t *buff, uint32_t buffLen,
    BslCid cid, CRYPT_EAL_PkeyCtx **ealPubKey)
{
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_ML_KEM, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = CRYPT_EAL_PkeySetParaById(pctx, (uint32_t)cid);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }
    CRYPT_EAL_PkeyPub pub = {.id = CRYPT_PKEY_ML_KEM, .key.kemEk = {.data = buff, .len = buffLen}};
    ret = CRYPT_EAL_PkeySetPub(pctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *ealPubKey = pctx;
    return ret;
}

static int32_t ParseMlKemPrikeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, uint8_t *buff, uint32_t buffLen,
    BslCid cid, CRYPT_EAL_PkeyCtx **ealPrikey)
{
    uint8_t *tmpBuff = buff;
    uint32_t tmpBuffLen = buffLen;
    BSL_ASN1_Buffer asn1[CRYPT_ML_KEM_PRVKEY_IDX + 1] = {0};
    int32_t ret = CRYPT_DECODE_MlkemPrikeyAsn1Buff(tmpBuff, tmpBuffLen, asn1, CRYPT_ML_KEM_PRVKEY_IDX + 1);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint8_t *decapsKeyBuff = asn1[CRYPT_ML_KEM_PRVKEY_IDX].buff;
    uint32_t decapsKeyBuffLen = asn1[CRYPT_ML_KEM_PRVKEY_IDX].len;
    uint8_t *seedBuff = asn1[CRYPT_ML_KEM_PRVKEY_SEED_IDX].buff;
    uint32_t seedBuffLen = asn1[CRYPT_ML_KEM_PRVKEY_SEED_IDX].len;
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_ML_KEM, CRYPT_EAL_PKEY_UNKNOWN_OPERATE,
        attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    ret = CRYPT_EAL_PkeySetParaById(pctx, (uint32_t)cid);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    BSL_Param priParam[3] = {
        {CRYPT_PARAM_ML_KEM_PRVKEY, BSL_PARAM_TYPE_OCTETS, decapsKeyBuff, decapsKeyBuffLen, 0},
        {CRYPT_PARAM_ML_KEM_PRVKEY_SEED, BSL_PARAM_TYPE_OCTETS, seedBuff, seedBuffLen, 0},
        BSL_PARAM_END
    };
    ret = CRYPT_EAL_PkeySetPrvEx(pctx, priParam);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = CRYPT_EAL_PkeyPrvCheck(pctx);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *ealPrikey = pctx;
    return CRYPT_SUCCESS;
}
#endif

#ifdef HITLS_CRYPTO_HSS_LMS
static int32_t ParseHssPubkeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName,
    BSL_ASN1_BitString *bitPubkey, CRYPT_EAL_PkeyCtx **ealPubKey)
{
    if (bitPubkey->len <= sizeof(uint32_t)) {
        BSL_ERR_PUSH_ERROR(CRYPT_HSS_INVALID_KEY_LEN);
        return CRYPT_HSS_INVALID_KEY_LEN;
    }
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_HSS_LMS,
        CRYPT_EAL_PKEY_UNKNOWN_OPERATE, attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    uint32_t levels = BSL_ByteToUint32(bitPubkey->buff);
    BSL_Param pubParam[3] = {
        {CRYPT_PARAM_HSS_LEVEL, BSL_PARAM_TYPE_UINT32, &levels, sizeof(levels), 0},
        {CRYPT_PARAM_HSS_PUBKEY, BSL_PARAM_TYPE_OCTETS, bitPubkey->buff + sizeof(uint32_t),
            bitPubkey->len - sizeof(uint32_t), 0},
        BSL_PARAM_END
    };
    int32_t ret = CRYPT_EAL_PkeySetPubEx(pctx, pubParam);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *ealPubKey = pctx;
    return CRYPT_SUCCESS;
}

#endif

#if defined(HITLS_CRYPTO_XMSS) || defined(HITLS_CRYPTO_XMSSMT)
static int32_t ParseXmssPubKeyAsn1Buff(CRYPT_EAL_LibCtx *libCtx, const char *attrName, BSL_ASN1_BitString *bitPubkey,
                                       CRYPT_EAL_PkeyCtx **ealPubKey, bool isXmss)
{
    uint8_t *p = bitPubkey->buff;
    if (bitPubkey->len <= 4 || (bitPubkey->len - 4) % 2 != 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_XMSS_ERR_INVALID_KEY);
        return CRYPT_XMSS_ERR_INVALID_KEY;
    }
    CRYPT_PKEY_AlgId pkeyAlg = isXmss ? CRYPT_PKEY_XMSS : CRYPT_PKEY_XMSSMT;
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libCtx, pkeyAlg, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }

    int32_t ret = CRYPT_EAL_PkeyCtrl(pctx, CRYPT_CTRL_SET_XMSS_XDR_ALG_TYPE, p, 4);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    uint32_t hashLen = (bitPubkey->len - 4) / 2;
    uint8_t *data = p + 4;
    CRYPT_EAL_PkeyPub pub = {.id = pkeyAlg, .key.xmssPub = {.root = data, .seed = data + hashLen, .len = hashLen}};
    ret = CRYPT_EAL_PkeySetPub(pctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    *ealPubKey = pctx;
    return ret;
}
#endif /* defined(HITLS_CRYPTO_XMSS) || defined(HITLS_CRYPTO_XMSSMT) */

#ifdef HITLS_CRYPTO_SLH_DSA
static int32_t ParseSlhDsaPubkeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName,
    const BSL_ASN1_BitString *pubKey, BslCid cid, CRYPT_EAL_PkeyCtx **ealPubKey)
{
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_SLH_DSA,
        CRYPT_EAL_PKEY_UNKNOWN_OPERATE, attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = CRYPT_EAL_PkeySetParaById(pctx, (uint32_t)cid);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        return ret;
    }
    // Get key length (n) for this parameter set
    uint32_t n = 0;
    ret = CRYPT_EAL_PkeyCtrl(pctx, CRYPT_CTRL_GET_SLH_DSA_KEY_LEN, &n, sizeof(uint32_t));
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (pubKey->len != 2 * n) { // Public key is seed + root.
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(CRYPT_DECODE_ASN1_BUFF_FAILED);
        return CRYPT_DECODE_ASN1_BUFF_FAILED;
    }
    CRYPT_SlhDsaPub slhdsaPub = {.seed = pubKey->buff, .root = pubKey->buff + n, .len = n};
    CRYPT_EAL_PkeyPub pub = {.id = CRYPT_PKEY_SLH_DSA, .key.slhDsaPub = slhdsaPub};
    ret = CRYPT_EAL_PkeySetPub(pctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *ealPubKey = pctx;
    return ret;
}

static int32_t SlhDsaCheckOneAsymPubKey(const uint8_t *privateKey, uint32_t privateKeyLen,
    const BSL_ASN1_BitString *publicKey)
{
    if (privateKeyLen % 4 != 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_PAIRWISE_CHECK_FAIL);
        return CRYPT_SLHDSA_PAIRWISE_CHECK_FAIL;
    }
    uint32_t publicKeyLen = privateKeyLen / 2;
    if (publicKey->len != publicKeyLen || memcmp(publicKey->buff, privateKey + publicKeyLen, publicKeyLen) != 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_PAIRWISE_CHECK_FAIL);
        return CRYPT_SLHDSA_PAIRWISE_CHECK_FAIL;
    }
    return CRYPT_SUCCESS;
}

static int32_t ParseSlhDsaPrikeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName,
    const CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo, CRYPT_EAL_PkeyCtx **ealPrikey)
{
    uint8_t *tmpBuff = pk8PrikeyInfo->pkeyRawKey;
    uint32_t tmpBuffLen = pk8PrikeyInfo->pkeyRawKeyLen;

    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_SLH_DSA,
        CRYPT_EAL_PKEY_UNKNOWN_OPERATE, attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = CRYPT_EAL_PkeySetParaById(pctx, (uint32_t)pk8PrikeyInfo->keyType);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    // Get key length (n) for this parameter set
    uint32_t n = 0;
    ret = CRYPT_EAL_PkeyCtrl(pctx, CRYPT_CTRL_GET_SLH_DSA_KEY_LEN, &n, sizeof(uint32_t));
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (tmpBuffLen != n * 4) { // Private key is seed + prf + pub.seed + pub.root (4 * n bytes)
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(CRYPT_DECODE_ASN1_BUFF_FAILED);
        return CRYPT_DECODE_ASN1_BUFF_FAILED;
    }
    CRYPT_SlhDsaPrv slhdsaPrv = {
        .seed = tmpBuff, .prf = tmpBuff + n, .pub = {.seed = tmpBuff + n * 2, .root = tmpBuff + n * 3, .len = n}};
    CRYPT_EAL_PkeyPrv prv = {.id = CRYPT_PKEY_SLH_DSA, .key.slhDsaPrv = slhdsaPrv};
    ret = CRYPT_EAL_PkeySetPrv(pctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (pk8PrikeyInfo->publicKey.buff != NULL) {
        ret = SlhDsaCheckOneAsymPubKey(tmpBuff, tmpBuffLen, &pk8PrikeyInfo->publicKey);
        if (ret != CRYPT_SUCCESS) {
            CRYPT_EAL_PkeyFreeCtx(pctx);
            return ret;
        }
#ifdef HITLS_CRYPTO_SLH_DSA_CHECK
        ret = CRYPT_EAL_PkeyPrvCheck(pctx);
        if (ret != CRYPT_SUCCESS) {
            CRYPT_EAL_PkeyFreeCtx(pctx);
            return ret;
        }
#endif
    }
    *ealPrikey = pctx;
    return CRYPT_SUCCESS;
}
#endif

#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) || defined(HITLS_CRYPTO_COMPOSITE_KEM)
static int32_t ParseCompositePubkeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, uint8_t *buff,
                                            uint32_t buffLen, BslCid cid, CRYPT_EAL_PkeyCtx **ealPubKey)
{
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_COMPOSITE,
        CRYPT_EAL_PKEY_UNKNOWN_OPERATE, attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = CRYPT_EAL_PkeySetParaById(pctx, (uint32_t)cid);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    CRYPT_EAL_PkeyPub pub = {.id = CRYPT_PKEY_COMPOSITE, .key.compositePub = {.data = buff, .len = buffLen}};
    ret = CRYPT_EAL_PkeySetPub(pctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *ealPubKey = pctx;
    return CRYPT_SUCCESS;
}

static int32_t ParseCompositePrikeyAsn1Buff(CRYPT_EAL_LibCtx *libctx, const char *attrName, uint8_t *buff,
                                            uint32_t buffLen, BslCid cid, CRYPT_EAL_PkeyCtx **ealPrikey)
{
    CRYPT_EAL_PkeyCtx *pctx = CRYPT_EAL_ProviderPkeyNewCtx(libctx, CRYPT_PKEY_COMPOSITE,
        CRYPT_EAL_PKEY_UNKNOWN_OPERATE, attrName);
    if (pctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = CRYPT_EAL_PkeySetParaById(pctx, (uint32_t)cid);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    CRYPT_EAL_PkeyPrv prv = {.id = CRYPT_PKEY_COMPOSITE, .key.compositePrv = {.data = buff, .len = buffLen}};
    ret = CRYPT_EAL_PkeySetPrv(pctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pctx);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *ealPrikey = pctx;
    return CRYPT_SUCCESS;
}
#endif

static int32_t ParsePk8PrikeyAsn1(CRYPT_EAL_LibCtx *libctx, const char *attrName,
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo, CRYPT_EAL_PkeyCtx **ealPriKey)
{
    switch (pk8PrikeyInfo->keyType) {
#ifdef HITLS_CRYPTO_RSA
        case BSL_CID_RSA:
        case BSL_CID_RSASSAPSS:
            return ParseRsaPrikeyAsn1Buff(libctx, attrName, pk8PrikeyInfo->pkeyRawKey, pk8PrikeyInfo->pkeyRawKeyLen,
                &pk8PrikeyInfo->keyParam, pk8PrikeyInfo->keyType, ealPriKey);
#endif
#ifdef HITLS_CRYPTO_DSA
        case BSL_CID_DSA:
            return ParseDsaKeyParamAsn1Buff(libctx, attrName, 1, pk8PrikeyInfo->pkeyRawKey,
                pk8PrikeyInfo->pkeyRawKeyLen, &pk8PrikeyInfo->keyParam, ealPriKey);
#endif
#ifdef HITLS_CRYPTO_DH
        case BSL_CID_DH:
            return ParseDhKeyParamAsn1Buff(libctx, attrName, 1, pk8PrikeyInfo->pkeyRawKey, pk8PrikeyInfo->pkeyRawKeyLen,
                &pk8PrikeyInfo->keyParam, ealPriKey);
#endif
#if defined(HITLS_CRYPTO_ECDSA) || defined(HITLS_CRYPTO_SM2)
        case BSL_CID_EC_PUBLICKEY:
        case BSL_CID_SM2PRIME256:
            return ParseEccPrikeyAsn1Buff(libctx, attrName, pk8PrikeyInfo->pkeyRawKey, pk8PrikeyInfo->pkeyRawKeyLen,
                &pk8PrikeyInfo->keyParam, ealPriKey);
#endif
#ifdef HITLS_CRYPTO_ED25519
        case BSL_CID_ED25519:
            return ParseCurve25519PrikeyAsn1Buff(libctx, attrName, pk8PrikeyInfo->pkeyRawKey,
                pk8PrikeyInfo->pkeyRawKeyLen, ealPriKey, CRYPT_PKEY_ED25519);
#endif
#ifdef HITLS_CRYPTO_X25519
        case BSL_CID_X25519:
            return ParseCurve25519PrikeyAsn1Buff(libctx, attrName, pk8PrikeyInfo->pkeyRawKey,
                pk8PrikeyInfo->pkeyRawKeyLen, ealPriKey, CRYPT_PKEY_X25519);
#endif
#ifdef HITLS_CRYPTO_MLDSA
        case BSL_CID_ML_DSA_44:
        case BSL_CID_ML_DSA_65:
        case BSL_CID_ML_DSA_87:
            return ParseMldsaPrikeyAsn1Buff(libctx, attrName, pk8PrikeyInfo, ealPriKey);
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) && defined(HITLS_CRYPTO_RSA)
        case BSL_CID_MLDSA44_RSA2048_PSS_SHA256:
        case BSL_CID_MLDSA44_RSA2048_PKCS15_SHA256:
        case BSL_CID_MLDSA65_RSA3072_PSS_SHA512:
        case BSL_CID_MLDSA65_RSA3072_PKCS15_SHA512:
        case BSL_CID_MLDSA65_RSA4096_PSS_SHA512:
        case BSL_CID_MLDSA65_RSA4096_PKCS15_SHA512:
        case BSL_CID_MLDSA87_RSA3072_PSS_SHA512:
        case BSL_CID_MLDSA87_RSA4096_PSS_SHA512:
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) && defined(HITLS_CRYPTO_ECDSA)
        case BSL_CID_MLDSA44_ECDSA_P256_SHA256:
        case BSL_CID_MLDSA65_ECDSA_P256_SHA512:
        case BSL_CID_MLDSA65_ECDSA_P384_SHA512:
        case BSL_CID_MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512:
        case BSL_CID_MLDSA87_ECDSA_P384_SHA512:
        case BSL_CID_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512:
        case BSL_CID_MLDSA87_ECDSA_P521_SHA512:
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) && defined(HITLS_CRYPTO_ED25519)
        case BSL_CID_MLDSA44_ED25519_SHA512:
        case BSL_CID_MLDSA65_ED25519_SHA512:
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_CRYPTO_RSA)
        case BSL_CID_MLKEM768_RSA2048_SHA3_256:
        case BSL_CID_MLKEM768_RSA3072_SHA3_256:
        case BSL_CID_MLKEM768_RSA4096_SHA3_256:
        case BSL_CID_MLKEM1024_RSA3072_SHA3_256:
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_CRYPTO_X25519)
        case BSL_CID_MLKEM768_X25519_SHA3_256:
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_CRYPTO_ECDH)
        case BSL_CID_MLKEM768_ECDH_P256_SHA3_256:
        case BSL_CID_MLKEM768_ECDH_P384_SHA3_256:
        case BSL_CID_MLKEM768_ECDH_BRAINPOOLP256R1_SHA3_256:
        case BSL_CID_MLKEM1024_ECDH_P384_SHA3_256:
        case BSL_CID_MLKEM1024_ECDH_BRAINPOOLP384R1_SHA3_256:
        case BSL_CID_MLKEM1024_ECDH_P521_SHA3_256:
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) || defined(HITLS_CRYPTO_COMPOSITE_KEM)
            return ParseCompositePrikeyAsn1Buff(libctx, attrName, pk8PrikeyInfo->pkeyRawKey,
                                                pk8PrikeyInfo->pkeyRawKeyLen, pk8PrikeyInfo->keyType, ealPriKey);
#endif
#ifdef HITLS_CRYPTO_SLH_DSA
        case BSL_CID_SLH_DSA_SHA2_128S:
        case BSL_CID_SLH_DSA_SHAKE_128S:
        case BSL_CID_SLH_DSA_SHA2_128F:
        case BSL_CID_SLH_DSA_SHAKE_128F:
        case BSL_CID_SLH_DSA_SHA2_192S:
        case BSL_CID_SLH_DSA_SHAKE_192S:
        case BSL_CID_SLH_DSA_SHA2_192F:
        case BSL_CID_SLH_DSA_SHAKE_192F:
        case BSL_CID_SLH_DSA_SHA2_256S:
        case BSL_CID_SLH_DSA_SHAKE_256S:
        case BSL_CID_SLH_DSA_SHA2_256F:
        case BSL_CID_SLH_DSA_SHAKE_256F:
        case BSL_CID_HASH_SLH_DSA_SHA2_128S_WITH_SHA256:
        case BSL_CID_HASH_SLH_DSA_SHA2_128F_WITH_SHA256:
        case BSL_CID_HASH_SLH_DSA_SHA2_192S_WITH_SHA512:
        case BSL_CID_HASH_SLH_DSA_SHA2_192F_WITH_SHA512:
        case BSL_CID_HASH_SLH_DSA_SHA2_256S_WITH_SHA512:
        case BSL_CID_HASH_SLH_DSA_SHA2_256F_WITH_SHA512:
        case BSL_CID_HASH_SLH_DSA_SHAKE_128S_WITH_SHAKE128:
        case BSL_CID_HASH_SLH_DSA_SHAKE_128F_WITH_SHAKE128:
        case BSL_CID_HASH_SLH_DSA_SHAKE_192S_WITH_SHAKE256:
        case BSL_CID_HASH_SLH_DSA_SHAKE_192F_WITH_SHAKE256:
        case BSL_CID_HASH_SLH_DSA_SHAKE_256S_WITH_SHAKE256:
        case BSL_CID_HASH_SLH_DSA_SHAKE_256F_WITH_SHAKE256:
            return ParseSlhDsaPrikeyAsn1Buff(libctx, attrName, pk8PrikeyInfo, ealPriKey);
#endif
#ifdef HITLS_CRYPTO_MLKEM
        case BSL_CID_ML_KEM_512:
        case BSL_CID_ML_KEM_768:
        case BSL_CID_ML_KEM_1024:
            return ParseMlKemPrikeyAsn1Buff(libctx, attrName, pk8PrikeyInfo->pkeyRawKey, pk8PrikeyInfo->pkeyRawKeyLen,
                pk8PrikeyInfo->keyType, ealPriKey);
#endif
        default:
            return CRYPT_DECODE_UNSUPPORTED_PKCS8_TYPE;
    }
}

static int32_t ParseSubPubkeyAsn1(CRYPT_EAL_LibCtx *libctx, const char *attrName,
    CRYPT_DECODE_SubPubkeyInfo *subPubkeyInfo, CRYPT_EAL_PkeyCtx **ealPubKey)
{
#if defined(HITLS_CRYPTO_ECDSA) || defined(HITLS_CRYPTO_SM2) || defined(HITLS_CRYPTO_RSA) || \
    defined(HITLS_CRYPTO_DSA) || defined(HITLS_CRYPTO_DH)
    BSL_ASN1_Buffer *algParam = &subPubkeyInfo->keyParam;
#endif
    BSL_ASN1_BitString *bitPubkey = &subPubkeyInfo->pubKey;
    BslCid cid = subPubkeyInfo->keyType;
    switch (cid) {
#if defined(HITLS_CRYPTO_ECDSA) || defined(HITLS_CRYPTO_SM2)
        case BSL_CID_EC_PUBLICKEY:
        case BSL_CID_SM2PRIME256:
            return ParseEccPubkeyAsn1Buff(libctx, attrName, bitPubkey, algParam, ealPubKey);
#endif
#ifdef HITLS_CRYPTO_RSA
        case BSL_CID_RSA:
        case BSL_CID_RSASSAPSS:
            return ParseRsaPubkeyAsn1Buff(libctx, attrName, bitPubkey->buff, bitPubkey->len, algParam, ealPubKey, cid);
#endif
#ifdef HITLS_CRYPTO_DSA
        case BSL_CID_DSA:
            return ParseDsaKeyParamAsn1Buff(libctx, attrName, 0, bitPubkey->buff, bitPubkey->len, algParam, ealPubKey);
#endif
#ifdef HITLS_CRYPTO_DH
        case BSL_CID_DH:
            return ParseDhKeyParamAsn1Buff(libctx, attrName, 0, bitPubkey->buff, bitPubkey->len, algParam, ealPubKey);
#endif
#ifdef HITLS_CRYPTO_ED25519
        case BSL_CID_ED25519:
            return ParseCurve25519PubkeyAsn1Buff(libctx, attrName, bitPubkey->buff, bitPubkey->len, ealPubKey,
                CRYPT_PKEY_ED25519);
#endif
#ifdef HITLS_CRYPTO_X25519
        case BSL_CID_X25519:
            return ParseCurve25519PubkeyAsn1Buff(libctx, attrName, bitPubkey->buff, bitPubkey->len, ealPubKey,
                CRYPT_PKEY_X25519);
#endif
#ifdef HITLS_CRYPTO_MLDSA
        case BSL_CID_ML_DSA_44:
        case BSL_CID_ML_DSA_65:
        case BSL_CID_ML_DSA_87:
            return ParseMldsaPubkeyAsn1Buff(libctx, attrName, bitPubkey, cid, ealPubKey);
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) && defined(HITLS_CRYPTO_RSA)
        case BSL_CID_MLDSA44_RSA2048_PSS_SHA256:
        case BSL_CID_MLDSA44_RSA2048_PKCS15_SHA256:
        case BSL_CID_MLDSA65_RSA3072_PSS_SHA512:
        case BSL_CID_MLDSA65_RSA3072_PKCS15_SHA512:
        case BSL_CID_MLDSA65_RSA4096_PSS_SHA512:
        case BSL_CID_MLDSA65_RSA4096_PKCS15_SHA512:
        case BSL_CID_MLDSA87_RSA3072_PSS_SHA512:
        case BSL_CID_MLDSA87_RSA4096_PSS_SHA512:
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) && defined(HITLS_CRYPTO_ECDSA)
        case BSL_CID_MLDSA44_ECDSA_P256_SHA256:
        case BSL_CID_MLDSA65_ECDSA_P256_SHA512:
        case BSL_CID_MLDSA65_ECDSA_P384_SHA512:
        case BSL_CID_MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512:
        case BSL_CID_MLDSA87_ECDSA_P384_SHA512:
        case BSL_CID_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512:
        case BSL_CID_MLDSA87_ECDSA_P521_SHA512:
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) && defined(HITLS_CRYPTO_ED25519)
        case BSL_CID_MLDSA44_ED25519_SHA512:
        case BSL_CID_MLDSA65_ED25519_SHA512:
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_CRYPTO_RSA)
        case BSL_CID_MLKEM768_RSA2048_SHA3_256:
        case BSL_CID_MLKEM768_RSA3072_SHA3_256:
        case BSL_CID_MLKEM768_RSA4096_SHA3_256:
        case BSL_CID_MLKEM1024_RSA3072_SHA3_256:
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_CRYPTO_X25519)
        case BSL_CID_MLKEM768_X25519_SHA3_256:
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_KEM) && defined(HITLS_CRYPTO_ECDH)
        case BSL_CID_MLKEM768_ECDH_P256_SHA3_256:
        case BSL_CID_MLKEM768_ECDH_P384_SHA3_256:
        case BSL_CID_MLKEM768_ECDH_BRAINPOOLP256R1_SHA3_256:
        case BSL_CID_MLKEM1024_ECDH_P384_SHA3_256:
        case BSL_CID_MLKEM1024_ECDH_BRAINPOOLP384R1_SHA3_256:
        case BSL_CID_MLKEM1024_ECDH_P521_SHA3_256:
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) || defined(HITLS_CRYPTO_COMPOSITE_KEM)
            return ParseCompositePubkeyAsn1Buff(libctx, attrName, bitPubkey->buff, bitPubkey->len, cid, ealPubKey);
#endif
#ifdef HITLS_CRYPTO_SLH_DSA
        case BSL_CID_SLH_DSA_SHA2_128S:
        case BSL_CID_SLH_DSA_SHAKE_128S:
        case BSL_CID_SLH_DSA_SHA2_128F:
        case BSL_CID_SLH_DSA_SHAKE_128F:
        case BSL_CID_SLH_DSA_SHA2_192S:
        case BSL_CID_SLH_DSA_SHAKE_192S:
        case BSL_CID_SLH_DSA_SHA2_192F:
        case BSL_CID_SLH_DSA_SHAKE_192F:
        case BSL_CID_SLH_DSA_SHA2_256S:
        case BSL_CID_SLH_DSA_SHAKE_256S:
        case BSL_CID_SLH_DSA_SHA2_256F:
        case BSL_CID_SLH_DSA_SHAKE_256F:
        case BSL_CID_HASH_SLH_DSA_SHA2_128S_WITH_SHA256:
        case BSL_CID_HASH_SLH_DSA_SHA2_128F_WITH_SHA256:
        case BSL_CID_HASH_SLH_DSA_SHA2_192S_WITH_SHA512:
        case BSL_CID_HASH_SLH_DSA_SHA2_192F_WITH_SHA512:
        case BSL_CID_HASH_SLH_DSA_SHA2_256S_WITH_SHA512:
        case BSL_CID_HASH_SLH_DSA_SHA2_256F_WITH_SHA512:
        case BSL_CID_HASH_SLH_DSA_SHAKE_128S_WITH_SHAKE128:
        case BSL_CID_HASH_SLH_DSA_SHAKE_128F_WITH_SHAKE128:
        case BSL_CID_HASH_SLH_DSA_SHAKE_192S_WITH_SHAKE256:
        case BSL_CID_HASH_SLH_DSA_SHAKE_192F_WITH_SHAKE256:
        case BSL_CID_HASH_SLH_DSA_SHAKE_256S_WITH_SHAKE256:
        case BSL_CID_HASH_SLH_DSA_SHAKE_256F_WITH_SHAKE256:
            return ParseSlhDsaPubkeyAsn1Buff(libctx, attrName, bitPubkey, cid, ealPubKey);
#endif
#ifdef HITLS_CRYPTO_MLKEM
        case BSL_CID_ML_KEM_512:
        case BSL_CID_ML_KEM_768:
        case BSL_CID_ML_KEM_1024:
            return ParseMlKemPubkeyAsn1Buff(libctx, attrName, bitPubkey->buff, bitPubkey->len, cid, ealPubKey);
#endif
#ifdef HITLS_CRYPTO_XMSS
        case BSL_CID_XMSS:
            return ParseXmssPubKeyAsn1Buff(libctx, attrName, bitPubkey, ealPubKey, true);
#endif
#ifdef HITLS_CRYPTO_XMSSMT
        case BSL_CID_XMSSMT:
            return ParseXmssPubKeyAsn1Buff(libctx, attrName, bitPubkey, ealPubKey, false);
#endif
#ifdef HITLS_CRYPTO_HSS_LMS
        case BSL_CID_HSS_LMS:
            return ParseHssPubkeyAsn1Buff(libctx, attrName, bitPubkey, ealPubKey);
#endif
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_DECODE_UNKNOWN_OID);
            return CRYPT_DECODE_UNKNOWN_OID;
    }
}

int32_t ParsePk8PriKeyBuff(CRYPT_EAL_LibCtx *libctx, const char *attrName, BSL_Buffer *buff,
    CRYPT_EAL_PkeyCtx **ealPriKey)
{
    uint8_t *tmpBuff = buff->data;
    uint32_t tmpBuffLen = buff->dataLen;

    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo pk8PrikeyInfo = {0};
    int32_t ret = CRYPT_DECODE_Pkcs8Info(tmpBuff, tmpBuffLen, NULL, &pk8PrikeyInfo);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return ParsePk8PrikeyAsn1(libctx, attrName, &pk8PrikeyInfo, ealPriKey);
}

#ifdef HITLS_CRYPTO_KEY_EPKI
int32_t ParsePk8EncPriKeyBuff(CRYPT_EAL_LibCtx *libctx, const char *attrName, BSL_Buffer *buff, const BSL_Buffer *pwd,
    CRYPT_EAL_PkeyCtx **ealPriKey)
{
    BSL_Buffer decode = {0};
    int32_t ret = CRYPT_DECODE_Pkcs8PrvDecrypt(libctx, attrName, buff, pwd, NULL, &decode);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = ParsePk8PriKeyBuff(libctx, attrName, &decode, ealPriKey);
    BSL_SAL_ClearFree(decode.data, decode.dataLen);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
    }
    return ret;
}
#endif

int32_t CRYPT_EAL_ParseAsn1SubPubkey(CRYPT_EAL_LibCtx *libctx, const char *attrName, uint8_t *buff, uint32_t buffLen,
    void **ealPubKey, bool isComplete)
{
    CRYPT_DECODE_SubPubkeyInfo subPubkeyInfo = {0};
    int32_t ret = CRYPT_DECODE_SubPubkey(buff, buffLen, NULL, &subPubkeyInfo, isComplete);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return ParseSubPubkeyAsn1(libctx, attrName, &subPubkeyInfo, (CRYPT_EAL_PkeyCtx **)ealPubKey);
}
#endif // HITLS_CRYPTO_KEY_DECODE

#ifdef HITLS_CRYPTO_KEY_ENCODE

#ifdef HITLS_CRYPTO_RSA
static int32_t EncodePssParam(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_ASN1_Buffer *pssParam)
{
    if (pssParam == NULL) {
        return CRYPT_SUCCESS;
    }
    int32_t padType = 0;
    CRYPT_RSA_PssPara rsaPssParam = {0};
    int32_t ret = CRYPT_EAL_GetRsaPssPara(ealPubKey, &rsaPssParam, &padType);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (padType != CRYPT_EMSA_PSS) {
        pssParam->tag = BSL_ASN1_TAG_NULL;
        return CRYPT_SUCCESS;
    }
    pssParam->tag = BSL_ASN1_TAG_SEQUENCE | BSL_ASN1_TAG_CONSTRUCTED;
    return CRYPT_EAL_EncodeRsaPssAlgParam(&rsaPssParam, &pssParam->buff, &pssParam->len);
}

int32_t EncodeRsaPubkeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_ASN1_Buffer *pssParam, BSL_Buffer *encodePub)
{
    CRYPT_EAL_PkeyPub pub;
    int32_t ret = GetRsaPubKey(ealPubKey, &pub);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    BSL_ASN1_Buffer pubAsn1[CRYPT_RSA_PUB_E_IDX + 1] = {
        {BSL_ASN1_TAG_INTEGER, pub.key.rsaPub.nLen, pub.key.rsaPub.n},
        {BSL_ASN1_TAG_INTEGER, pub.key.rsaPub.eLen, pub.key.rsaPub.e},
    };
    ret = CRYPT_ENCODE_RsaPubkeyAsn1Buff(pubAsn1, encodePub);
    BSL_SAL_Free(pub.key.rsaPub.n); // n and e are malloc together in GetRsaPubKey, free one is enough
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = EncodePssParam(ealPubKey, pssParam);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(encodePub->data);
        BSL_ERR_PUSH_ERROR(ret);
    }
    return ret;
}

static int32_t EncodeRsaPrvKey(CRYPT_EAL_PkeyCtx *ealPriKey, CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo)
{
    int32_t pad = CRYPT_RSA_PADDINGMAX;
    BslCid cid = (BslCid)CRYPT_PKEY_RSA;
    CRYPT_RSA_PssPara rsaPssParam = {0};
    int32_t ret = CRYPT_EAL_GetRsaPssPara(ealPriKey, &rsaPssParam, &pad);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    BSL_Buffer tmp = {0};
    switch (pad) {
        case CRYPT_EMSA_PSS:
            ret = EncodeRsaPrikeyAsn1Buff(ealPriKey, &tmp);
            if (ret != BSL_SUCCESS) {
                return ret;
            }
            ret = CRYPT_EAL_EncodeRsaPssAlgParam(&rsaPssParam, &pk8PrikeyInfo->keyParam.buff,
                &pk8PrikeyInfo->keyParam.len);
            if (ret != BSL_SUCCESS) {
                BSL_SAL_ClearFree(tmp.data, tmp.dataLen);
                BSL_ERR_PUSH_ERROR(ret);
                return ret;
            }
            pk8PrikeyInfo->keyParam.tag = BSL_ASN1_TAG_SEQUENCE | BSL_ASN1_TAG_CONSTRUCTED;
            cid = BSL_CID_RSASSAPSS;
            break;
        default:
            ret = EncodeRsaPrikeyAsn1Buff(ealPriKey, &tmp);
            if (ret != BSL_SUCCESS) {
                BSL_ERR_PUSH_ERROR(ret);
                return ret;
            }
            pk8PrikeyInfo->keyParam.tag = BSL_ASN1_TAG_NULL;
            break;
    }
    pk8PrikeyInfo->pkeyRawKey = tmp.data;
    pk8PrikeyInfo->pkeyRawKeyLen = tmp.dataLen;
    pk8PrikeyInfo->keyType = cid;
    return CRYPT_SUCCESS;
}

static bool RsaPrvPubExpIsZero(const CRYPT_RsaPrv *rsaPrv)
{
    if (rsaPrv->e == NULL || rsaPrv->eLen == 0) {
        return true;
    }
    for (uint32_t i = 0; i < rsaPrv->eLen; i++) {
        if (rsaPrv->e[i] != 0) {
            return false;
        }
    }
    return true;
}

int32_t EncodeRsaPrikeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPriKey, BSL_Buffer *encode)
{
    static const struct {
        uint8_t valueOffset;
        uint8_t lenOffset;
    } fields[] = {
        {offsetof(CRYPT_RsaPrv, n), offsetof(CRYPT_RsaPrv, nLen)},
        {offsetof(CRYPT_RsaPrv, e), offsetof(CRYPT_RsaPrv, eLen)},
        {offsetof(CRYPT_RsaPrv, d), offsetof(CRYPT_RsaPrv, dLen)},
        {offsetof(CRYPT_RsaPrv, p), offsetof(CRYPT_RsaPrv, pLen)},
        {offsetof(CRYPT_RsaPrv, q), offsetof(CRYPT_RsaPrv, qLen)},
        {offsetof(CRYPT_RsaPrv, dP), offsetof(CRYPT_RsaPrv, dPLen)},
        {offsetof(CRYPT_RsaPrv, dQ), offsetof(CRYPT_RsaPrv, dQLen)},
        {offsetof(CRYPT_RsaPrv, qInv), offsetof(CRYPT_RsaPrv, qInvLen)},
    };
    uint8_t version = 0;
    BSL_ASN1_Buffer asn1[CRYPT_RSA_PRV_OTHER_PRIME_IDX + 1] = {
        {BSL_ASN1_TAG_INTEGER, sizeof(version), &version},
    };
    CRYPT_EAL_PkeyPrv rsaPrv = {0};
    int32_t ret = CRYPT_EAL_InitRsaPrv(ealPriKey, &rsaPrv);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = CRYPT_EAL_PkeyGetPrv(ealPriKey, &rsaPrv);
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }
    if (RsaPrvPubExpIsZero(&rsaPrv.key.rsaPrv)) {
        ret = CRYPT_RSA_ERR_INPUT_VALUE;
        goto ERR;
    }
    for (uint32_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        asn1[i + 1].tag = BSL_ASN1_TAG_INTEGER;
        asn1[i + 1].buff = *CRYPT_FIELD_REF(uint8_t *, &rsaPrv.key.rsaPrv, fields[i].valueOffset);
        asn1[i + 1].len = *CRYPT_FIELD_REF(uint32_t, &rsaPrv.key.rsaPrv, fields[i].lenOffset);
    }

    ret = CRYPT_ENCODE_RsaPrikeyAsn1Buff(asn1, CRYPT_RSA_PRV_OTHER_PRIME_IDX + 1, encode);
ERR:
    CRYPT_EAL_DeinitRsaPrv(&rsaPrv);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
    }
    return ret;
}
#endif

#if defined(HITLS_CRYPTO_ECDSA) || defined(HITLS_CRYPTO_SM2)
static inline void SetAsn1Buffer(BSL_ASN1_Buffer *asn, uint8_t tag, uint32_t len, uint8_t *buff)
{
    asn->tag = tag;
    asn->len = len;
    asn->buff = buff;
}

static int32_t GenAndGetEccPubkey(CRYPT_EAL_PkeyCtx *ealPriKey, uint8_t **pubOut, uint32_t *pubLenOut)
{
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_GEN_ECC_PUBLICKEY, NULL, 0);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    CRYPT_EAL_PkeyPub pubKey;
    ret = GetCommonPubKey(ealPriKey, &pubKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *pubOut = pubKey.key.eccPub.data;
    *pubLenOut = pubKey.key.eccPub.len;
    return CRYPT_SUCCESS;
}

static int32_t EncodeEccKeyPair(CRYPT_EAL_PkeyCtx *ealPriKey, CRYPT_PKEY_AlgId cid, BSL_ASN1_Buffer *asn1,
    BSL_Buffer *encode)
{
    int32_t ret;
    uint32_t flag = 0;
    ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_GET_FLAG, &flag, sizeof(flag));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    bool includePubKey = flag & CRYPT_ECC_PRIKEY_NO_PUBKEY ? false : true;
    uint32_t keyLen = CRYPT_EAL_PkeyGetKeyLen(ealPriKey);
    if (keyLen == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_EAL_ALG_NOT_SUPPORT);
        return CRYPT_EAL_ALG_NOT_SUPPORT;
    }
    uint8_t *pri = (uint8_t *)BSL_SAL_Malloc(keyLen);
    if (pri == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    CRYPT_EAL_PkeyPrv prv = {.id = cid, .key.eccPrv = {.data = pri, .len = keyLen}};
    uint8_t *pub = NULL;
    do {
        ret = CRYPT_EAL_PkeyGetPrv(ealPriKey, &prv);
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            break;
        }
        SetAsn1Buffer(asn1 + CRYPT_ECPRIKEY_PRIKEY_IDX, BSL_ASN1_TAG_OCTETSTRING, prv.key.eccPrv.len,
            prv.key.eccPrv.data);
        if (includePubKey) {
            uint32_t pubLen = 0;
            ret = GenAndGetEccPubkey(ealPriKey, &pub, &pubLen);
            if (ret != CRYPT_SUCCESS) {
                break;
            }
            BSL_ASN1_BitString bitStr = {pub, pubLen, 0};
            SetAsn1Buffer(asn1 + CRYPT_ECPRIKEY_PUBKEY_IDX, BSL_ASN1_TAG_BITSTRING, sizeof(BSL_ASN1_BitString),
                (uint8_t *)&bitStr);
            ret = CRYPT_ENCODE_EccPrikeyAsn1Buff(asn1, CRYPT_ECPRIKEY_PUBKEY_IDX + 1, encode);
        } else {
            // Optional placeholder [1] publicKey
            asn1[CRYPT_ECPRIKEY_PUBKEY_IDX].tag = BSL_ASN1_TAG_OCTETSTRING;
            ret = CRYPT_ENCODE_EccPrikeyAsn1Buff(asn1, CRYPT_ECPRIKEY_PUBKEY_IDX + 1, encode);
        }
    } while (0);
    BSL_SAL_ClearFree(pri, keyLen);
    BSL_SAL_Free(pub);
    return ret;
}

int32_t EncodeEccPrikeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPriKey, BSL_ASN1_Buffer *pk8AlgoParam, BSL_Buffer *encode)
{
    uint8_t version = 1;
    BSL_ASN1_Buffer asn1[CRYPT_ECPRIKEY_PUBKEY_IDX + 1] = {
        {BSL_ASN1_TAG_INTEGER, sizeof(version), &version}, {0}, {0}, {0}
    };

    CRYPT_PKEY_AlgId cid = CRYPT_EAL_PkeyGetId(ealPriKey);
    BslOidString *oid = cid == CRYPT_PKEY_SM2 ? BSL_OBJ_GetOID((BslCid)CRYPT_ECC_SM2) :
        BSL_OBJ_GetOID((BslCid)CRYPT_EAL_PkeyGetParaId(ealPriKey));
    if (oid == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_ERR_ALGID);
        return CRYPT_ERR_ALGID;
    }
    BSL_ASN1_Buffer *tmp = pk8AlgoParam == NULL ? asn1 + CRYPT_ECPRIKEY_PARAM_IDX : pk8AlgoParam; // pkcs1 or pkcs8
    tmp->buff = (uint8_t *)oid->octs;
    tmp->len = oid->octetLen;
    tmp->tag = BSL_ASN1_TAG_OBJECT_ID;

    return EncodeEccKeyPair(ealPriKey, cid, asn1, encode);
}

static int32_t EncodeEccPk8PrikeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPriKey,
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo)
{
    BSL_Buffer privateKey = {0};
    int32_t ret = EncodeEccPrikeyAsn1Buff(ealPriKey, &pk8PrikeyInfo->keyParam, &privateKey);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    pk8PrikeyInfo->pkeyRawKey = privateKey.data;
    pk8PrikeyInfo->pkeyRawKeyLen = privateKey.dataLen;
    pk8PrikeyInfo->keyType = BSL_CID_EC_PUBLICKEY;
    return CRYPT_SUCCESS;
}

static int32_t EncodeEccPubkeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_ASN1_Buffer *ecParamOid, BSL_Buffer *encodePub)
{
    BslOidString *oid = NULL;
    if (CRYPT_EAL_PkeyGetId(ealPubKey) == CRYPT_PKEY_SM2) {
        oid = BSL_OBJ_GetOID((BslCid)CRYPT_ECC_SM2);
    } else {
        CRYPT_PKEY_ParaId paraId = CRYPT_EAL_PkeyGetParaId(ealPubKey);
        oid = BSL_OBJ_GetOID((BslCid)paraId);
    }
    if (oid == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_ERR_ALGID);
        return CRYPT_ERR_ALGID;
    }
    ecParamOid->buff = (uint8_t *)oid->octs;
    ecParamOid->len = oid->octetLen;
    ecParamOid->tag = BSL_ASN1_TAG_OBJECT_ID;

    CRYPT_EAL_PkeyPub pubKey;
    int32_t ret = GetCommonPubKey(ealPubKey, &pubKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    encodePub->data = pubKey.key.eccPub.data;
    encodePub->dataLen = pubKey.key.eccPub.len;
    return ret;
}
#endif // HITLS_CRYPTO_ECDSA || HITLS_CRYPTO_SM2

#if defined(HITLS_CRYPTO_MLDSA) || defined(HITLS_CRYPTO_MLKEM)
static void CleanSeedAndPrivKeyAsn1Buff(BSL_ASN1_Buffer *seedAsn1, BSL_ASN1_Buffer *prvKeyAsn1)
{
    BSL_SAL_CleanseData(seedAsn1->buff, seedAsn1->len);
    if (prvKeyAsn1->buff != NULL) {
        BSL_SAL_CleanseData(prvKeyAsn1->buff, prvKeyAsn1->len);
        BSL_SAL_Free(prvKeyAsn1->buff);
        prvKeyAsn1->buff = NULL;
    }
}

static bool ParseEncodeOutputFormat(const BSL_Param *formatParam, uint32_t maxFormat, uint32_t *outputFormat)
{
    if (formatParam->valueType != BSL_PARAM_TYPE_UINT32_PTR || formatParam->valueLen != sizeof(uint32_t) ||
        formatParam->value == NULL) {
        return false;
    }
    uint32_t format;
    (void)memcpy(&format, formatParam->value, sizeof(format));
    if (format > maxFormat) {
        return false;
    }
    *outputFormat = format;
    return true;
}
#endif

#ifdef HITLS_CRYPTO_MLDSA
static int32_t EncodeMldsaPubkeyBuff(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_Buffer *bitStr)
{
    uint32_t pubLen = 0;
    int ret = CRYPT_EAL_PkeyCtrl(ealPubKey, CRYPT_CTRL_GET_PUBKEY_LEN, &pubLen, sizeof(uint32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    uint8_t *pub = (uint8_t *)BSL_SAL_Malloc(pubLen);
    if (pub == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    CRYPT_EAL_PkeyPub pubKey = {.id = CRYPT_PKEY_ML_DSA, .key.mldsaPub = {.data = pub, .len = pubLen}};
    ret = CRYPT_EAL_PkeyGetPub(ealPubKey, &pubKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(pub);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    bitStr->data = pubKey.key.mldsaPub.data;
    bitStr->dataLen = pubKey.key.mldsaPub.len;
    return CRYPT_SUCCESS;
}

static int32_t EncodeMldsaPubkeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_Buffer *bitStr, BslCid *bslCid)
{
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPubKey, CRYPT_CTRL_GET_PARAID, bslCid, sizeof(int32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return EncodeMldsaPubkeyBuff(ealPubKey, bitStr);
}

static int32_t ProcessMldsaPrvkeyBothFormat(BSL_ASN1_Buffer *seedAsn1, BSL_ASN1_Buffer *prvKeyAsn1, BSL_Buffer *bitStr)
{
    BSL_ASN1_TemplateItem items[] = {
        {BSL_ASN1_TAG_SEQUENCE | BSL_ASN1_TAG_CONSTRUCTED, 0, 0},
        {BSL_ASN1_TAG_OCTETSTRING, 0, 1}, {BSL_ASN1_TAG_OCTETSTRING, 0, 1}
    };
    BSL_ASN1_Template templ = {items, 3};
    seedAsn1->tag = BSL_ASN1_TAG_OCTETSTRING;
    BSL_ASN1_Buffer asn1Arr[2] = {*seedAsn1, *prvKeyAsn1};
    return BSL_ASN1_EncodeTemplate(&templ, asn1Arr, sizeof(asn1Arr) / sizeof(asn1Arr[0]), &bitStr->data,
        &bitStr->dataLen);
}

static int32_t ProcessMldsaPrvkeySeedOnlyFormat(BSL_ASN1_Buffer *seedAsn1, BSL_Buffer *bitStr)
{
    BSL_ASN1_TemplateItem seedItem[] = {{BSL_ASN1_CLASS_CTX_SPECIFIC, 0, 0}};
    BSL_ASN1_Template templ = {seedItem, 1};
    return BSL_ASN1_EncodeTemplate(&templ, seedAsn1, 1, &bitStr->data, &bitStr->dataLen);
}

static int32_t ProcessMldsaPrvkeyOnlyFormat(BSL_ASN1_Buffer *prvKeyAsn1, BSL_Buffer *bitStr)
{
    BSL_ASN1_TemplateItem prvKeyItem[] = {{BSL_ASN1_TAG_OCTETSTRING, 0, 0}};
    BSL_ASN1_Template templ = {prvKeyItem, 1};
    return BSL_ASN1_EncodeTemplate(&templ, prvKeyAsn1, 1, &bitStr->data, &bitStr->dataLen);
}

static int32_t GetMldsaDefaultOutputFormat(CRYPT_EAL_PkeyCtx *ealPriKey, uint32_t *outputFormat)
{
    uint8_t seed[MLDSA_SEED_BYTES_LEN] = {0};
    BSL_ERR_SET_MARK();
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_GET_MLDSA_SEED, seed, MLDSA_SEED_BYTES_LEN);
    BSL_ERR_POP_TO_MARK();
    BSL_SAL_CleanseData(seed, MLDSA_SEED_BYTES_LEN);
    if (ret != CRYPT_SUCCESS) {
        if (ret != CRYPT_MLDSA_SEED_NOT_SET) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        *outputFormat = CRYPT_ALGO_MLDSA_PRIV_FORMAT_PRIV_ONLY;
        return CRYPT_SUCCESS;
    }
    *outputFormat = CRYPT_ALGO_MLDSA_PRIV_FORMAT_SEED_ONLY;
    return CRYPT_SUCCESS;
}

static int32_t GetMldsaOutputFormat(CRYPT_EAL_PkeyCtx *ealPriKey, const BSL_Param *param, uint32_t *outputFormat)
{
    const BSL_Param *formatParam = BSL_PARAM_FindConstParam(param, CRYPT_PARAM_ENCODE_OUTPUT_FORMATS);
    if (formatParam == NULL) {
        return GetMldsaDefaultOutputFormat(ealPriKey, outputFormat);
    }
    if (!ParseEncodeOutputFormat(formatParam, (uint32_t)CRYPT_ALGO_MLDSA_PRIV_FORMAT_SEED_ONLY, outputFormat)) {
        BSL_ERR_PUSH_ERROR(CRYPT_MLDSA_PRVKEY_FORMAT_ERROR);
        return CRYPT_MLDSA_PRVKEY_FORMAT_ERROR;
    }
    return CRYPT_SUCCESS;
}

static int32_t GetMldsaSkInfo(CRYPT_EAL_PkeyCtx *ealPriKey, uint32_t format, BSL_ASN1_Buffer *seedAsn1,
    BSL_ASN1_Buffer *prvKeyAsn1)
{
    bool needSeed = (format != (uint32_t)CRYPT_ALGO_MLDSA_PRIV_FORMAT_PRIV_ONLY);
    bool needPrv = (format != (uint32_t)CRYPT_ALGO_MLDSA_PRIV_FORMAT_SEED_ONLY);
    BSL_Param getParams[3] = {0};
    uint32_t index = 0;

    if (needSeed) {
        getParams[index] = (BSL_Param){
            CRYPT_PARAM_ML_DSA_PRVKEY_SEED, BSL_PARAM_TYPE_OCTETS, seedAsn1->buff, seedAsn1->len, 0};
        index++;
    }
    if (needPrv) {
        int32_t ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_GET_PRVKEY_LEN, &prvKeyAsn1->len, sizeof(uint32_t));
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        prvKeyAsn1->buff = BSL_SAL_Malloc(prvKeyAsn1->len);
        if (prvKeyAsn1->buff == NULL) {
            BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
            return CRYPT_MEM_ALLOC_FAIL;
        }
        getParams[index] = (BSL_Param){
            CRYPT_PARAM_ML_DSA_PRVKEY, BSL_PARAM_TYPE_OCTETS, prvKeyAsn1->buff, prvKeyAsn1->len, 0};
        index++;
    }

    return CRYPT_EAL_PkeyGetPrvEx(ealPriKey, getParams);
}

static int32_t EncodeMldsaPrvkeyByFormat(uint32_t format, BSL_ASN1_Buffer *seedAsn1, BSL_ASN1_Buffer *prvKeyAsn1,
    BSL_Buffer *bitStr)
{
    switch (format) {
        case CRYPT_ALGO_MLDSA_PRIV_FORMAT_SEED_ONLY:
            return ProcessMldsaPrvkeySeedOnlyFormat(seedAsn1, bitStr);
        case CRYPT_ALGO_MLDSA_PRIV_FORMAT_BOTH:
            return ProcessMldsaPrvkeyBothFormat(seedAsn1, prvKeyAsn1, bitStr);
        case CRYPT_ALGO_MLDSA_PRIV_FORMAT_PRIV_ONLY:
            return ProcessMldsaPrvkeyOnlyFormat(prvKeyAsn1, bitStr);
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_MLDSA_PRVKEY_FORMAT_ERROR);
            return CRYPT_MLDSA_PRVKEY_FORMAT_ERROR;
    }
}

static int32_t ProcessMldsaPrvkeyFormat(CRYPT_EAL_PkeyCtx *ealPriKey, uint32_t format, BSL_Buffer *bitStr)
{
    uint8_t seedBuf[MLDSA_SEED_BYTES_LEN] = {0};
    BSL_ASN1_Buffer seedAsn1 = {BSL_ASN1_CLASS_CTX_SPECIFIC, MLDSA_SEED_BYTES_LEN, seedBuf};
    BSL_ASN1_Buffer prvKeyAsn1 = {BSL_ASN1_TAG_OCTETSTRING, 0, NULL};

    BSL_ERR_SET_MARK();
    int32_t ret = GetMldsaSkInfo(ealPriKey, format, &seedAsn1, &prvKeyAsn1);
    BSL_ERR_POP_TO_MARK();
    if (ret != CRYPT_SUCCESS) {
        if (ret == CRYPT_MLDSA_SEED_NOT_SET) {
            ret = CRYPT_MLDSA_PRVKEY_FORMAT_ERROR;
        }
        BSL_ERR_PUSH_ERROR(ret);
        CleanSeedAndPrivKeyAsn1Buff(&seedAsn1, &prvKeyAsn1);
        return ret;
    }
    ret = EncodeMldsaPrvkeyByFormat(format, &seedAsn1, &prvKeyAsn1, bitStr);
    CleanSeedAndPrivKeyAsn1Buff(&seedAsn1, &prvKeyAsn1);
    return ret;
}

static int32_t SetMldsaOneAsymmetricKeyPublicKey(CRYPT_EAL_PkeyCtx *ealPriKey,
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo)
{
    BSL_Buffer publicKey = {0};
    int32_t ret = EncodeMldsaPubkeyBuff(ealPriKey, &publicKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(publicKey.data);
        return ret;
    }
    pk8PrikeyInfo->publicKey.buff = publicKey.data;
    pk8PrikeyInfo->publicKey.len = publicKey.dataLen;
    pk8PrikeyInfo->publicKey.unusedBits = 0;
    return CRYPT_SUCCESS;
}

static int32_t EncodeMldsaPrikeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPriKey, const BSL_Param *param,
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo)
{
    BslCid cid;
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_GET_PARAID, &cid, sizeof(cid));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint32_t outputFormat = CRYPT_ALGO_MLDSA_PRIV_FORMAT_SEED_ONLY;
    ret = GetMldsaOutputFormat(ealPriKey, param, &outputFormat);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    BSL_Buffer privateKey = {0};
    ret = ProcessMldsaPrvkeyFormat(ealPriKey, outputFormat, &privateKey);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    pk8PrikeyInfo->pkeyRawKey = privateKey.data;
    pk8PrikeyInfo->pkeyRawKeyLen = privateKey.dataLen;
    pk8PrikeyInfo->keyType = cid;
    if (BSL_PARAM_FindConstParam(param, CRYPT_PARAM_ENCODE_ONE_ASYMMETRIC_KEY) != NULL) {
        return SetMldsaOneAsymmetricKeyPublicKey(ealPriKey, pk8PrikeyInfo);
    }
    return CRYPT_SUCCESS;
}
#endif // HITLS_CRYPTO_MLDSA

#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) || defined(HITLS_CRYPTO_COMPOSITE_KEM)
static int32_t EncodeCompositePubKeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_Buffer *bitStr, BslCid *bslCid)
{
    uint32_t pubKeyLen = 0;
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPubKey, CRYPT_CTRL_GET_PUBKEY_LEN, &pubKeyLen, sizeof(uint32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = CRYPT_EAL_PkeyCtrl(ealPubKey, CRYPT_CTRL_GET_PARAID, bslCid, sizeof(int32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint8_t *pub = (uint8_t *)BSL_SAL_Malloc(pubKeyLen);
    if (pub == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    CRYPT_EAL_PkeyPub pubKey = {.id = CRYPT_PKEY_COMPOSITE, .key.compositePub = {.data = pub, .len = pubKeyLen}};
    ret = CRYPT_EAL_PkeyGetPub(ealPubKey, &pubKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(pub);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    bitStr->data = pubKey.key.compositePub.data;
    bitStr->dataLen = pubKey.key.compositePub.len;
    return CRYPT_SUCCESS;
}

static int32_t EncodeCompositePrvKeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPriKey,
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo)
{
    BslCid cid;
    uint32_t prvKeyLen = 0;
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_GET_PRVKEY_LEN, &prvKeyLen, sizeof(uint32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_GET_PARAID, &cid, sizeof(cid));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint8_t *prv = (uint8_t *)BSL_SAL_Malloc(prvKeyLen);
    if (prv == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    CRYPT_EAL_PkeyPrv prvKey = {.id = CRYPT_PKEY_COMPOSITE, .key.compositePrv = {.data = prv, .len = prvKeyLen}};
    ret = CRYPT_EAL_PkeyGetPrv(ealPriKey, &prvKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_ClearFree(prv, prvKeyLen);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    pk8PrikeyInfo->pkeyRawKey = prvKey.key.compositePrv.data;
    pk8PrikeyInfo->pkeyRawKeyLen = prvKey.key.compositePrv.len;
    pk8PrikeyInfo->keyType = cid;
    return CRYPT_SUCCESS;
}
#endif // HITLS_CRYPTO_COMPOSITE_SIGN || HITLS_CRYPTO_COMPOSITE_KEM

#if defined(HITLS_CRYPTO_ED25519) || defined(HITLS_CRYPTO_X25519)
static int32_t EncodeCurve25519PubkeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_Buffer *bitStr)
{
    CRYPT_EAL_PkeyPub pubKey;
    int32_t ret = GetCommonPubKey(ealPubKey, &pubKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    bitStr->data = pubKey.key.curve25519Pub.data;
    bitStr->dataLen = pubKey.key.curve25519Pub.len;
    return CRYPT_SUCCESS;
}

static int32_t EncodeCurve25519PrikeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPriKey, int32_t algId,
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo)
{
    uint8_t keyBuff[32] = {0};
    CRYPT_EAL_PkeyPrv prv = {.id = algId, .key.curve25519Prv = {.data = keyBuff, .len = sizeof(keyBuff)}};
    int32_t ret = CRYPT_EAL_PkeyGetPrv(ealPriKey, &prv);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    BSL_ASN1_TemplateItem octStr[] = {{BSL_ASN1_TAG_OCTETSTRING, 0, 0}};
    BSL_ASN1_Template templ = {octStr, 1};
    BSL_ASN1_Buffer prvAsn1 = {BSL_ASN1_TAG_OCTETSTRING, prv.key.curve25519Prv.len, prv.key.curve25519Prv.data};
    uint8_t *priv = NULL;
    uint32_t privLen = 0;
    ret = BSL_ASN1_EncodeTemplate(&templ, &prvAsn1, 1, &priv, &privLen);
    BSL_SAL_CleanseData(keyBuff, sizeof(keyBuff));
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    pk8PrikeyInfo->pkeyRawKey = priv;
    pk8PrikeyInfo->pkeyRawKeyLen = privLen;
    pk8PrikeyInfo->keyType = (BslCid)algId;
    return CRYPT_SUCCESS;
}
#endif // HITLS_CRYPTO_ED25519 || HITLS_CRYPTO_X25519

#ifdef HITLS_CRYPTO_SLH_DSA
static int32_t EncodeSlhDsaPubkeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_Buffer *bitStr, BslCid *bslCid)
{
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPubKey, CRYPT_CTRL_GET_PARAID, bslCid, sizeof(int32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint32_t n = 0;
    ret = CRYPT_EAL_PkeyCtrl(ealPubKey, CRYPT_CTRL_GET_SLH_DSA_KEY_LEN, &n, sizeof(uint32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint32_t pubKeyLen = n * 2; // seed + root
    uint8_t *pub = (uint8_t *)BSL_SAL_Malloc(pubKeyLen);
    if (pub == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    CRYPT_SlhDsaPub slhdsaPub = {.seed = pub, .root = pub + n, .len = n};
    CRYPT_EAL_PkeyPub pubKey = {.id = CRYPT_PKEY_SLH_DSA, .key.slhDsaPub = slhdsaPub};
    ret = CRYPT_EAL_PkeyGetPub(ealPubKey, &pubKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(pub);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    bitStr->data = pub;
    bitStr->dataLen = pubKeyLen;
    return CRYPT_SUCCESS;
}

static int32_t SlhDsaGetOneAsymPubKey(CRYPT_EAL_PkeyCtx *ealPriKey, uint32_t n,
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo)
{
    uint32_t pubKeyLen = n * 2; // seed + root
    uint8_t *pub = (uint8_t *)BSL_SAL_Malloc(pubKeyLen);
    if (pub == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    CRYPT_SlhDsaPub slhdsaPub = {.seed = pub, .root = pub + n, .len = n};
    CRYPT_EAL_PkeyPub pubKey = {.id = CRYPT_PKEY_SLH_DSA, .key.slhDsaPub = slhdsaPub};
    int32_t ret = CRYPT_EAL_PkeyGetPub(ealPriKey, &pubKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(pub);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    pk8PrikeyInfo->publicKey.buff = pub;
    pk8PrikeyInfo->publicKey.len = pubKeyLen;
    pk8PrikeyInfo->publicKey.unusedBits = 0;
    return CRYPT_SUCCESS;
}

static int32_t EncodeSlhDsaPrikeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPriKey, const BSL_Param *param,
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo)
{
    BslCid cid;
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_GET_PARAID, &cid, sizeof(cid));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint32_t n = 0;
    ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_GET_SLH_DSA_KEY_LEN, &n, sizeof(n));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint32_t privateKeyLen = n * 4;
    uint8_t *privateKey = BSL_SAL_Malloc(privateKeyLen);
    if (privateKey == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    CRYPT_SlhDsaPrv slhDsaPrivateKey = {
        .seed = privateKey,
        .prf = privateKey + n,
        .pub = {.seed = privateKey + n * 2, .root = privateKey + n * 3, .len = n},
    };
    CRYPT_EAL_PkeyPrv privateKeyInfo = {.id = CRYPT_PKEY_SLH_DSA, .key.slhDsaPrv = slhDsaPrivateKey};
    ret = CRYPT_EAL_PkeyGetPrv(ealPriKey, &privateKeyInfo);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_ClearFree(privateKey, privateKeyLen);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    pk8PrikeyInfo->pkeyRawKey = privateKey;
    pk8PrikeyInfo->pkeyRawKeyLen = privateKeyLen;
    pk8PrikeyInfo->keyType = cid;
    if (param != NULL && BSL_PARAM_FindConstParam(param, CRYPT_PARAM_ENCODE_ONE_ASYMMETRIC_KEY) != NULL) {
        return SlhDsaGetOneAsymPubKey(ealPriKey, n, pk8PrikeyInfo);
    }
    return CRYPT_SUCCESS;
}
#endif // HITLS_CRYPTO_SLH_DSA

#ifdef HITLS_CRYPTO_MLKEM
static int32_t EncodeMlKemPubkeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_Buffer *bitStr, BslCid *bslCid)
{
    uint32_t pubLen = 0;
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPubKey, CRYPT_CTRL_GET_PUBKEY_LEN, &pubLen, sizeof(uint32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = CRYPT_EAL_PkeyCtrl(ealPubKey, CRYPT_CTRL_GET_PARAID, bslCid, sizeof(int32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint8_t *pub = (uint8_t *)BSL_SAL_Malloc(pubLen);
    if (pub == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    CRYPT_EAL_PkeyPub pubKey = {.id = CRYPT_PKEY_ML_KEM, .key.kemEk = {.data = pub, .len = pubLen}};
    ret = CRYPT_EAL_PkeyGetPub(ealPubKey, &pubKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(pub);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    bitStr->data = pubKey.key.kemEk.data;
    bitStr->dataLen = pubKey.key.kemEk.len;
    return CRYPT_SUCCESS;
}

static int32_t ProcessMlkemPrvkeyBothFormat(BSL_ASN1_Buffer *seedAsn1, BSL_ASN1_Buffer *prvKeyAsn1, BSL_Buffer *bitStr)
{
    BSL_ASN1_TemplateItem items[] = {
        {BSL_ASN1_TAG_SEQUENCE | BSL_ASN1_TAG_CONSTRUCTED, 0, 0},
        {BSL_ASN1_TAG_OCTETSTRING, 0, 1}, {BSL_ASN1_TAG_OCTETSTRING, 0, 1}
    };
    BSL_ASN1_Template templ = {items, 3};
    seedAsn1->tag = BSL_ASN1_TAG_OCTETSTRING;
    BSL_ASN1_Buffer asn1Arr[2] = {*seedAsn1, *prvKeyAsn1};
    return BSL_ASN1_EncodeTemplate(&templ, asn1Arr, sizeof(asn1Arr) / sizeof(asn1Arr[0]), &bitStr->data,
        &bitStr->dataLen);
}

static int32_t ProcessMlkemPrvkeySeedOnlyFormat(BSL_ASN1_Buffer *seedAsn1, BSL_Buffer *bitStr)
{
    BSL_ASN1_TemplateItem seedItem[] = {{BSL_ASN1_CLASS_CTX_SPECIFIC, 0, 0}};
    BSL_ASN1_Template templ = {seedItem, 1};
    return BSL_ASN1_EncodeTemplate(&templ, seedAsn1, 1, &bitStr->data, &bitStr->dataLen);
}

static int32_t ProcessMlkemPrvkeyDkOnlyFormat(BSL_ASN1_Buffer *prvKeyAsn1, BSL_Buffer *bitStr)
{
    BSL_ASN1_TemplateItem prvKeyItem[] = {{BSL_ASN1_TAG_OCTETSTRING, 0, 0}};
    BSL_ASN1_Template templ = {prvKeyItem, 1};
    return BSL_ASN1_EncodeTemplate(&templ, prvKeyAsn1, 1, &bitStr->data, &bitStr->dataLen);
}

static int32_t GetMlkemDefaultOutputFormat(CRYPT_EAL_PkeyCtx *ealPriKey, uint32_t *outputFormat)
{
    uint8_t seed[MLKEM_SEED_BYTES_LEN] = {0};
    BSL_ERR_SET_MARK();
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_GET_MLKEM_SEED, seed, MLKEM_SEED_BYTES_LEN);
    BSL_ERR_POP_TO_MARK();
    BSL_SAL_CleanseData(seed, MLKEM_SEED_BYTES_LEN);
    if (ret != CRYPT_SUCCESS) {
        if (ret != CRYPT_MLKEM_SEED_NOT_SET) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        *outputFormat = CRYPT_ALGO_MLKEM_DK_FORMAT_DK_ONLY;
        return CRYPT_SUCCESS;
    }
    *outputFormat = CRYPT_ALGO_MLKEM_DK_FORMAT_SEED_ONLY;
    return CRYPT_SUCCESS;
}

static int32_t GetMlkemOutputFormat(CRYPT_EAL_PkeyCtx *ealPriKey, const BSL_Param *param, uint32_t *outputFormat)
{
    const BSL_Param *formatParam = BSL_PARAM_FindConstParam(param, CRYPT_PARAM_ENCODE_OUTPUT_FORMATS);
    if (formatParam == NULL) {
        return GetMlkemDefaultOutputFormat(ealPriKey, outputFormat);
    }
    if (!ParseEncodeOutputFormat(formatParam, (uint32_t)CRYPT_ALGO_MLKEM_DK_FORMAT_SEED_ONLY, outputFormat)) {
        BSL_ERR_PUSH_ERROR(CRYPT_MLKEM_DK_FORMAT_ERROR);
        return CRYPT_MLKEM_DK_FORMAT_ERROR;
    }
    return CRYPT_SUCCESS;
}

static int32_t GetMlkemDkInfo(CRYPT_EAL_PkeyCtx *ealPriKey, uint32_t format, BSL_ASN1_Buffer *seedAsn1,
    BSL_ASN1_Buffer *dkAsn1)
{
    bool needSeed = (format != (uint32_t)CRYPT_ALGO_MLKEM_DK_FORMAT_DK_ONLY);
    bool needDk = (format != (uint32_t)CRYPT_ALGO_MLKEM_DK_FORMAT_SEED_ONLY);
    BSL_Param getParams[3] = {0};
    uint32_t index = 0;

    if (needSeed) {
        getParams[index] = (BSL_Param){CRYPT_PARAM_ML_KEM_PRVKEY_SEED, BSL_PARAM_TYPE_OCTETS, seedAsn1->buff,
            seedAsn1->len, 0};
        index++;
    }
    if (needDk) {
        int32_t ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_GET_PRVKEY_LEN, &dkAsn1->len, sizeof(uint32_t));
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        dkAsn1->buff = BSL_SAL_Malloc(dkAsn1->len);
        if (dkAsn1->buff == NULL) {
            BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
            return CRYPT_MEM_ALLOC_FAIL;
        }
        getParams[index] = (BSL_Param){CRYPT_PARAM_ML_KEM_PRVKEY, BSL_PARAM_TYPE_OCTETS, dkAsn1->buff,
            dkAsn1->len, 0};
        index++;
    }

    return CRYPT_EAL_PkeyGetPrvEx(ealPriKey, getParams);
}

static int32_t ProcessMlkemPrvkeyFormat(CRYPT_EAL_PkeyCtx *ealPriKey, const BSL_Param *param, BSL_Buffer *bitStr)
{
    uint32_t format = CRYPT_ALGO_MLKEM_DK_FORMAT_SEED_ONLY;
    uint8_t seedBuf[MLKEM_SEED_BYTES_LEN] = {0};
    BSL_ASN1_Buffer seedAsn1 = {BSL_ASN1_CLASS_CTX_SPECIFIC, MLKEM_SEED_BYTES_LEN, seedBuf};
    BSL_ASN1_Buffer dkAsn1 = {BSL_ASN1_TAG_OCTETSTRING, 0, NULL};
    int32_t ret = GetMlkemOutputFormat(ealPriKey, param, &format);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    BSL_ERR_SET_MARK();
    ret = GetMlkemDkInfo(ealPriKey, format, &seedAsn1, &dkAsn1);
    BSL_ERR_POP_TO_MARK();
    if (ret != CRYPT_SUCCESS) {
        if (ret == CRYPT_MLKEM_SEED_NOT_SET) {
            ret = CRYPT_MLKEM_DK_FORMAT_ERROR;
        }
        BSL_ERR_PUSH_ERROR(ret);
        CleanSeedAndPrivKeyAsn1Buff(&seedAsn1, &dkAsn1);
        return ret;
    }

    if (format == (uint32_t)CRYPT_ALGO_MLKEM_DK_FORMAT_SEED_ONLY) {
        ret = ProcessMlkemPrvkeySeedOnlyFormat(&seedAsn1, bitStr);
    } else if (format == (uint32_t)CRYPT_ALGO_MLKEM_DK_FORMAT_BOTH) {
        ret = ProcessMlkemPrvkeyBothFormat(&seedAsn1, &dkAsn1, bitStr);
    } else {
        ret = ProcessMlkemPrvkeyDkOnlyFormat(&dkAsn1, bitStr);
    }
    CleanSeedAndPrivKeyAsn1Buff(&seedAsn1, &dkAsn1);
    return ret;
}

static int32_t EncodeMlKemPrikeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPriKey, const BSL_Param *param,
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo)
{
    BslCid cid;
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPriKey, CRYPT_CTRL_GET_PARAID, &cid, sizeof(cid));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    BSL_Buffer privateKey = {0};
    ret = ProcessMlkemPrvkeyFormat(ealPriKey, param, &privateKey);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    pk8PrikeyInfo->pkeyRawKey = privateKey.data;
    pk8PrikeyInfo->pkeyRawKeyLen = privateKey.dataLen;
    pk8PrikeyInfo->keyType = cid;
    return CRYPT_SUCCESS;
}
#endif // HITLS_CRYPTO_MLKEM

#ifdef HITLS_CRYPTO_HSS_LMS
static int32_t EncodeHssPubkeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_Buffer *bitStr)
{
    uint32_t levels = 0;
    uint32_t allocLen = sizeof(levels) + CRYPT_HSS_PUBKEY_LEN;
    uint8_t *pub = (uint8_t *)BSL_SAL_Malloc(allocLen);
    if (pub == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    BSL_Param pubParam[3] = {
        {CRYPT_PARAM_HSS_LEVEL, BSL_PARAM_TYPE_UINT32, &levels, sizeof(levels), 0},
        {CRYPT_PARAM_HSS_PUBKEY, BSL_PARAM_TYPE_OCTETS, pub + sizeof(levels), CRYPT_HSS_PUBKEY_LEN, 0},
        BSL_PARAM_END
    };
    int32_t ret = CRYPT_EAL_PkeyGetPubEx(ealPubKey, pubParam);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(pub);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    BSL_Uint32ToByte(levels, pub);
    bitStr->data = pub;
    bitStr->dataLen = sizeof(levels) + pubParam[1].useLen;
    return CRYPT_SUCCESS;
}
#endif


#if defined(HITLS_CRYPTO_XMSS) || defined(HITLS_CRYPTO_XMSSMT)
static int32_t EncodeXmssPubkeyAsn1Buff(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_Buffer *bitStr)
{
    uint32_t pubLen = 0;
    int32_t ret = CRYPT_EAL_PkeyCtrl(ealPubKey, CRYPT_CTRL_GET_PUBKEY_LEN, &pubLen, sizeof(uint32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint32_t hashLen = (pubLen - 4) / 2; // 4 bytes for algorithm type
    uint8_t *pub = (uint8_t *)BSL_SAL_Malloc(pubLen);
    if (pub == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    ret = CRYPT_EAL_PkeyCtrl(ealPubKey, CRYPT_CTRL_GET_XMSS_XDR_ALG_TYPE, pub, 4);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(pub);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    CRYPT_EAL_PkeyPub pubKey = {.id = CRYPT_EAL_PkeyGetId(ealPubKey),
        .key.xmssPub = {.seed = pub + 4 + hashLen, .root = pub + 4, .len = hashLen}};
    ret = CRYPT_EAL_PkeyGetPub(ealPubKey, &pubKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(pub);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    bitStr->data = pub;
    bitStr->dataLen = pubLen;
    return CRYPT_SUCCESS;
}
#endif /* defined(HITLS_CRYPTO_XMSS) || defined(HITLS_CRYPTO_XMSSMT) */

static int32_t CRYPT_EAL_SubPubkeyGetInfo(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_ASN1_Buffer *algo, BSL_Buffer *bitStr)
{
    int32_t ret;
    int32_t cid = CRYPT_EAL_PkeyGetId(ealPubKey);
    BSL_Buffer bitTmp = {0};
    BSL_ASN1_Buffer algoId[BSL_ASN1_TAG_ALGOID_ANY_IDX + 1] = {0};
    switch (cid) {
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PKEY_RSA:
            ret = EncodeRsaPubkeyAsn1Buff(ealPubKey, &algoId[BSL_ASN1_TAG_ALGOID_ANY_IDX], &bitTmp);
            if (algoId[BSL_ASN1_TAG_ALGOID_ANY_IDX].tag == (BSL_ASN1_TAG_SEQUENCE | BSL_ASN1_TAG_CONSTRUCTED)) {
                cid = BSL_CID_RSASSAPSS;
            }
            break;
#endif
#ifdef HITLS_CRYPTO_DSA
        case CRYPT_PKEY_DSA:
            ret = EncodeDsaKeyParamAsn1Buff(ealPubKey, false, &algoId[BSL_ASN1_TAG_ALGOID_ANY_IDX], &bitTmp);
            break;
#endif
#ifdef HITLS_CRYPTO_DH
        case CRYPT_PKEY_DH:
            ret = EncodeDhKeyParamAsn1Buff(ealPubKey, 0, &algoId[BSL_ASN1_TAG_ALGOID_ANY_IDX], &bitTmp);
            break;
#endif
#if defined(HITLS_CRYPTO_ECDSA) || defined(HITLS_CRYPTO_SM2)
        case CRYPT_PKEY_ECDSA:
        case CRYPT_PKEY_SM2:
            cid = BSL_CID_EC_PUBLICKEY;
            ret = EncodeEccPubkeyAsn1Buff(ealPubKey, &algoId[BSL_ASN1_TAG_ALGOID_ANY_IDX], &bitTmp);
            break;
#endif
#ifdef HITLS_CRYPTO_ED25519
        case CRYPT_PKEY_ED25519:
            ret = EncodeCurve25519PubkeyAsn1Buff(ealPubKey, &bitTmp);
            break;
#endif
#ifdef HITLS_CRYPTO_X25519
        case CRYPT_PKEY_X25519:
            ret = EncodeCurve25519PubkeyAsn1Buff(ealPubKey, &bitTmp);
            break;
#endif
#ifdef HITLS_CRYPTO_MLDSA
        case CRYPT_PKEY_ML_DSA:
            ret = EncodeMldsaPubkeyAsn1Buff(ealPubKey, &bitTmp, (BslCid *)&cid);
            break;
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) || defined(HITLS_CRYPTO_COMPOSITE_KEM)
        case CRYPT_PKEY_COMPOSITE:
            ret = EncodeCompositePubKeyAsn1Buff(ealPubKey, &bitTmp, (BslCid *)&cid);
            break;
#endif
#ifdef HITLS_CRYPTO_SLH_DSA
        case CRYPT_PKEY_SLH_DSA:
            ret = EncodeSlhDsaPubkeyAsn1Buff(ealPubKey, &bitTmp, (BslCid *)&cid);
            break;
#endif
#ifdef HITLS_CRYPTO_MLKEM
        case CRYPT_PKEY_ML_KEM:
            ret = EncodeMlKemPubkeyAsn1Buff(ealPubKey, &bitTmp, (BslCid *)&cid);
            break;
#endif
#if defined(HITLS_CRYPTO_XMSS) || defined(HITLS_CRYPTO_XMSSMT)
#ifdef HITLS_CRYPTO_XMSS
        case CRYPT_PKEY_XMSS:
#endif
#ifdef HITLS_CRYPTO_XMSSMT
        case CRYPT_PKEY_XMSSMT:
#endif
            ret = EncodeXmssPubkeyAsn1Buff(ealPubKey, &bitTmp);
            break;
#endif
#ifdef HITLS_CRYPTO_HSS_LMS
        case CRYPT_PKEY_HSS_LMS:
            ret = EncodeHssPubkeyAsn1Buff(ealPubKey, &bitTmp);
            break;
#endif
        default:
            ret = CRYPT_DECODE_UNKNOWN_OID;
            break;
    }

    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    BslOidString *oidStr = BSL_OBJ_GetOID((BslCid)cid);
    if (oidStr == NULL) {
        BSL_SAL_Free(bitTmp.data);
        ret = CRYPT_ERR_ALGID;
        BSL_ERR_PUSH_ERROR(ret);
        goto EXIT;
    }
    algoId[BSL_ASN1_TAG_ALGOID_IDX].buff = (uint8_t *)oidStr->octs;
    algoId[BSL_ASN1_TAG_ALGOID_IDX].len = oidStr->octetLen;
    algoId[BSL_ASN1_TAG_ALGOID_IDX].tag = BSL_ASN1_TAG_OBJECT_ID;
    ret = CRYPT_ENCODE_AlgoIdAsn1Buff(algoId, BSL_ASN1_TAG_ALGOID_ANY_IDX + 1, &algo->buff, &algo->len);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(bitTmp.data);
        BSL_ERR_PUSH_ERROR(ret);
        goto EXIT;
    }
    bitStr->data = bitTmp.data;
    bitStr->dataLen = bitTmp.dataLen;
EXIT:
#if defined(HITLS_CRYPTO_RSA) || defined(HITLS_CRYPTO_DSA) || defined(HITLS_CRYPTO_DH)
    if (cid == (CRYPT_PKEY_AlgId)BSL_CID_RSASSAPSS || cid == (CRYPT_PKEY_AlgId)CRYPT_PKEY_DSA ||
        cid == (CRYPT_PKEY_AlgId)CRYPT_PKEY_DH) {
        BSL_SAL_Free(algoId[BSL_ASN1_TAG_ALGOID_ANY_IDX].buff);
    }
#endif
    return ret;
}

static bool IsOneAsymmetricKeyAlg(const CRYPT_EAL_PkeyCtx *ealPriKey)
{
    int32_t algId = CRYPT_EAL_PkeyGetId(ealPriKey);
    return algId == CRYPT_PKEY_ML_DSA || algId == CRYPT_PKEY_SLH_DSA;
}

static int32_t PreparePk8PrikeyInfo(CRYPT_EAL_PkeyCtx *ealPriKey, const BSL_Param *param,
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo *pk8PrikeyInfo)
{
    if (!IsOneAsymmetricKeyAlg(ealPriKey) && param != NULL &&
        BSL_PARAM_FindConstParam(param, CRYPT_PARAM_ENCODE_ONE_ASYMMETRIC_KEY) != NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_ENCODE_NO_SUPPORT_TYPE);
        return CRYPT_ENCODE_NO_SUPPORT_TYPE;
    }
    switch (CRYPT_EAL_PkeyGetId(ealPriKey)) {
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PKEY_RSA:
            return EncodeRsaPrvKey(ealPriKey, pk8PrikeyInfo);
#endif
#ifdef HITLS_CRYPTO_DSA
        case CRYPT_PKEY_DSA:
            return EncodeDsaPk8PrikeyAsn1Buff(ealPriKey, pk8PrikeyInfo);
#endif
#ifdef HITLS_CRYPTO_DH
        case CRYPT_PKEY_DH:
            return EncodeDhPk8PrikeyAsn1Buff(ealPriKey, pk8PrikeyInfo);
#endif
#if defined(HITLS_CRYPTO_ECDSA) || defined(HITLS_CRYPTO_SM2)
        case CRYPT_PKEY_ECDSA:
        case CRYPT_PKEY_SM2:
            return EncodeEccPk8PrikeyAsn1Buff(ealPriKey, pk8PrikeyInfo);
#endif
#ifdef HITLS_CRYPTO_ED25519
        case CRYPT_PKEY_ED25519:
            return EncodeCurve25519PrikeyAsn1Buff(ealPriKey, CRYPT_PKEY_ED25519, pk8PrikeyInfo);
#endif
#ifdef HITLS_CRYPTO_X25519
        case CRYPT_PKEY_X25519:
            return EncodeCurve25519PrikeyAsn1Buff(ealPriKey, CRYPT_PKEY_X25519, pk8PrikeyInfo);
#endif
#ifdef HITLS_CRYPTO_MLDSA
        case CRYPT_PKEY_ML_DSA:
            return EncodeMldsaPrikeyAsn1Buff(ealPriKey, param, pk8PrikeyInfo);
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) || defined(HITLS_CRYPTO_COMPOSITE_KEM)
        case CRYPT_PKEY_COMPOSITE:
            return EncodeCompositePrvKeyAsn1Buff(ealPriKey, pk8PrikeyInfo);
#endif
#ifdef HITLS_CRYPTO_SLH_DSA
        case CRYPT_PKEY_SLH_DSA:
            return EncodeSlhDsaPrikeyAsn1Buff(ealPriKey, param, pk8PrikeyInfo);
#endif
#ifdef HITLS_CRYPTO_MLKEM
        case CRYPT_PKEY_ML_KEM:
            return EncodeMlKemPrikeyAsn1Buff(ealPriKey, param, pk8PrikeyInfo);
#endif
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_ENCODE_NO_SUPPORT_TYPE);
            return CRYPT_ENCODE_NO_SUPPORT_TYPE;
    }
}

int32_t EncodePk8PriKeyBuff(CRYPT_EAL_PkeyCtx *ealPriKey, const BSL_Param *param, BSL_Buffer *asn1)
{
    int32_t ret;
    CRYPT_ENCODE_DECODE_Pk8PrikeyInfo pk8PrikeyInfo = {0};
    do {
        ret = PreparePk8PrikeyInfo(ealPriKey, param, &pk8PrikeyInfo);
        if (ret != CRYPT_SUCCESS) {
            break;
        }
        ret = CRYPT_ENCODE_Pkcs8Info(&pk8PrikeyInfo, asn1);
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            break;
        }
    } while (0);
    // rsa-pss mode release buffer
    if (pk8PrikeyInfo.keyParam.tag == (BSL_ASN1_TAG_SEQUENCE | BSL_ASN1_TAG_CONSTRUCTED)) {
        BSL_SAL_FREE(pk8PrikeyInfo.keyParam.buff);
    }
    BSL_SAL_Free(pk8PrikeyInfo.publicKey.buff);
    BSL_SAL_ClearFree(pk8PrikeyInfo.pkeyRawKey, pk8PrikeyInfo.pkeyRawKeyLen);
    return ret;
}

#ifdef HITLS_CRYPTO_KEY_EPKI
static int32_t CheckEncodeParam(const CRYPT_EncodeParam *encodeParam)
{
    if (encodeParam == NULL || encodeParam->param == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (encodeParam->deriveMode != CRYPT_DERIVE_PBKDF2) {
        BSL_ERR_PUSH_ERROR(CRYPT_ENCODE_NO_SUPPORT_TYPE);
        return CRYPT_ENCODE_NO_SUPPORT_TYPE;
    }
    CRYPT_Pbkdf2Param *pkcsParam = (CRYPT_Pbkdf2Param *)encodeParam->param;
    if (pkcsParam->pwdLen > PWD_MAX_LEN || (pkcsParam->pwd == NULL && pkcsParam->pwdLen != 0)) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    if (pkcsParam->pbesId != BSL_CID_PBES2 || pkcsParam->pbkdfId != BSL_CID_PBKDF2) {
        BSL_ERR_PUSH_ERROR(CRYPT_ERR_ALGID);
        return CRYPT_ERR_ALGID;
    }
    /* The PBES2 encoder does not store AEAD authentication tags. */
    uint32_t isAead = 0;
    int32_t ret = CRYPT_EAL_CipherGetInfo(pkcsParam->symId, CRYPT_INFO_IS_AEAD, &isAead);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (isAead != 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_ENCODE_NO_SUPPORT_TYPE);
        return CRYPT_ENCODE_NO_SUPPORT_TYPE;
    }
    return CRYPT_SUCCESS;
}

static int32_t GetEncodeUint32Param(const BSL_Param *param, int32_t key, uint32_t *value)
{
    const BSL_Param *item = BSL_PARAM_FindConstParam(param, key);
    if (item == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (item->valueType != BSL_PARAM_TYPE_UINT32 || item->value == NULL || item->valueLen != sizeof(*value)) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    (void)memcpy(value, item->value, sizeof(*value));
    return CRYPT_SUCCESS;
}

static int32_t ParseEncodeParam(const BSL_Param *param, CRYPT_EncodeParam *encodeParam,
    CRYPT_Pbkdf2Param *pkcsParam)
{
    static const uint16_t keys[] = {
        CRYPT_PARAM_ENCODE_DERIVE_MODE, CRYPT_PARAM_ENCODE_PBES_ID, CRYPT_PARAM_ENCODE_PBKDF_ID,
        CRYPT_PARAM_ENCODE_HMAC_ID,     CRYPT_PARAM_ENCODE_SYM_ID,  CRYPT_PARAM_ENCODE_SALT_LEN,
        CRYPT_PARAM_ENCODE_ITERATION,
    };
    static const uint8_t valueOffsets[] = {
        0,
        offsetof(CRYPT_Pbkdf2Param, pbesId),
        offsetof(CRYPT_Pbkdf2Param, pbkdfId),
        offsetof(CRYPT_Pbkdf2Param, hmacId),
        offsetof(CRYPT_Pbkdf2Param, symId),
        offsetof(CRYPT_Pbkdf2Param, saltLen),
        offsetof(CRYPT_Pbkdf2Param, itCnt),
    };

    if (param == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    for (uint32_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        uint32_t *value = i == 0 ? &encodeParam->deriveMode : CRYPT_FIELD_REF(uint32_t, pkcsParam, valueOffsets[i]);
        int32_t ret = GetEncodeUint32Param(param, keys[i], value);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
    }

    const BSL_Param *password = BSL_PARAM_FindConstParam(param, CRYPT_PARAM_ENCODE_PASSWORD);
    if (password == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (password->valueType != BSL_PARAM_TYPE_OCTETS ||
        (password->value == NULL && password->valueLen != 0)) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    pkcsParam->pwd = password->value;
    pkcsParam->pwdLen = password->valueLen;
    encodeParam->param = pkcsParam;
    return CRYPT_SUCCESS;
}

int32_t EncodePk8EncPriKeyBuff(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPriKey,
    const CRYPT_EncodeParam *encodeParam, const BSL_Param *param, BSL_Buffer *encode)
{
    CRYPT_EncodeParam parsedEncodeParam = {0};
    CRYPT_Pbkdf2Param parsedPkcsParam = {0};
    if (encodeParam == NULL) {
        int32_t ret = ParseEncodeParam(param, &parsedEncodeParam, &parsedPkcsParam);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        encodeParam = &parsedEncodeParam;
    }
    /* EncAlgid */
    int32_t ret = CheckEncodeParam(encodeParam);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    CRYPT_Pbkdf2Param *pkcs8Param = (CRYPT_Pbkdf2Param *)encodeParam->param;
    BSL_Buffer unEncrypted = {0};
    ret = EncodePk8PriKeyBuff(ealPriKey, param, &unEncrypted);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    BSL_ASN1_Buffer asn1[CRYPT_PKCS_ENCPRIKEY_MAX] = {0};

    ret = CRYPT_ENCODE_PkcsEncryptedBuff(libCtx, attrName, pkcs8Param, &unEncrypted, asn1);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_ClearFree(unEncrypted.data, unEncrypted.dataLen);
        return ret;
    }

    BSL_ASN1_Template templ = {g_pk8EncPriKeyTempl, sizeof(g_pk8EncPriKeyTempl) / sizeof(g_pk8EncPriKeyTempl[0])};
    ret = BSL_ASN1_EncodeTemplate(&templ, asn1, CRYPT_PKCS_ENCPRIKEY_MAX, &encode->data, &encode->dataLen);
    BSL_SAL_ClearFree(unEncrypted.data, unEncrypted.dataLen);
    BSL_SAL_ClearFree(asn1[CRYPT_PKCS_ENCPRIKEY_DERPARAM_IDX].buff, asn1[CRYPT_PKCS_ENCPRIKEY_DERPARAM_IDX].len);
    BSL_SAL_ClearFree(asn1[CRYPT_PKCS_ENCPRIKEY_SYMIV_IDX].buff, asn1[CRYPT_PKCS_ENCPRIKEY_SYMIV_IDX].len);
    BSL_SAL_Free(asn1[CRYPT_PKCS_ENCPRIKEY_ENCDATA_IDX].buff);
    return ret;
}
#endif // HITLS_CRYPTO_KEY_EPKI

int32_t CRYPT_EAL_EncodeAsn1SubPubkey(CRYPT_EAL_PkeyCtx *ealPubKey, bool isComplete, BSL_Buffer *encodeH)
{
    BSL_ASN1_Buffer algo = {0};
    BSL_Buffer bitStr;
    int32_t ret = CRYPT_EAL_SubPubkeyGetInfo(ealPubKey, &algo, &bitStr);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = CRYPT_ENCODE_SubPubkeyByInfo(&algo, &bitStr, encodeH, isComplete);
    BSL_SAL_Free(bitStr.data);
    BSL_SAL_Free(algo.buff);
    return ret;
}

#ifdef HITLS_CRYPTO_RSA
int32_t EncodeHashAlg(CRYPT_MD_AlgId mdId, BSL_ASN1_Buffer *asn)
{
    asn->tag = BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | CRYPT_ASN1_CTX_SPECIFIC_TAG_RSAPSS_HASH;
    if (mdId == CRYPT_MD_SHA1) {
        return CRYPT_SUCCESS;
    }

    BslOidString *oidStr = BSL_OBJ_GetOID((BslCid)mdId);
    if (oidStr == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_ERR_ALGID);
        return CRYPT_ERR_ALGID;
    }

    BSL_ASN1_TemplateItem hashTempl[] = {
        {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 0},
        {BSL_ASN1_TAG_OBJECT_ID, 0, 1},
        {BSL_ASN1_TAG_ANY, BSL_ASN1_FLAG_OPTIONAL, 1},
    };
    BSL_ASN1_Template templ = {hashTempl, sizeof(hashTempl) / sizeof(hashTempl[0])};
    BSL_ASN1_Buffer asnArr[2] = {
        {BSL_ASN1_TAG_OBJECT_ID, oidStr->octetLen, (uint8_t *)oidStr->octs},
        {BSL_ASN1_TAG_NULL, 0, NULL},
    };
    int32_t ret = BSL_ASN1_EncodeTemplate(&templ, asnArr, 2, &(asn->buff), &(asn->len)); // 2: oid and null
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return CRYPT_SUCCESS;
}

static int32_t EncodeMgfAlg(CRYPT_MD_AlgId mgfId, BSL_ASN1_Buffer *asn)
{
    asn->tag = BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | CRYPT_ASN1_CTX_SPECIFIC_TAG_RSAPSS_MASKGEN;
    if (mgfId == CRYPT_MD_SHA1) {
        return CRYPT_SUCCESS;
    }
    BslOidString *mgfStr = BSL_OBJ_GetOID(BSL_CID_MGF1);
    BslOidString *oidStr = BSL_OBJ_GetOID((BslCid)mgfId);
    if (mgfStr == NULL || oidStr == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_ERR_ALGID);
        return CRYPT_ERR_ALGID;
    }

    BSL_ASN1_TemplateItem mgfTempl[] = {
        {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 0},
        {BSL_ASN1_TAG_OBJECT_ID, 0, 1},
        {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 1},
        {BSL_ASN1_TAG_OBJECT_ID, 0, 2},
        {BSL_ASN1_TAG_ANY, BSL_ASN1_FLAG_OPTIONAL, 2},
    };
    BSL_ASN1_Template templ = {mgfTempl, sizeof(mgfTempl) / sizeof(mgfTempl[0])};
    BSL_ASN1_Buffer asnArr[3] = {
        {BSL_ASN1_TAG_OBJECT_ID, mgfStr->octetLen, (uint8_t *)mgfStr->octs},
        {BSL_ASN1_TAG_OBJECT_ID, oidStr->octetLen, (uint8_t *)oidStr->octs},
        {BSL_ASN1_TAG_NULL, 0, NULL}, // param
    };
    int32_t ret = BSL_ASN1_EncodeTemplate(&templ, asnArr, 3, &(asn->buff), &(asn->len));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return CRYPT_SUCCESS;
}

static int32_t EncodeSaltLen(int32_t saltLen, BSL_ASN1_Buffer *asn)
{
    asn->tag = BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | CRYPT_ASN1_CTX_SPECIFIC_TAG_RSAPSS_SALTLEN;
    if (saltLen == 20) { // 20 : default saltLen
        return CRYPT_SUCCESS;
    }
    BSL_ASN1_Buffer saltAsn = {0};
    int32_t ret = BSL_ASN1_EncodeLimb(BSL_ASN1_TAG_INTEGER, (uint64_t)saltLen, &saltAsn);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    BSL_ASN1_TemplateItem saltTempl = {BSL_ASN1_TAG_INTEGER, 0, 0};
    BSL_ASN1_Template templ = {&saltTempl, 1};
    ret = BSL_ASN1_EncodeTemplate(&templ, &saltAsn, 1, &(asn->buff), &(asn->len));
    BSL_SAL_Free(saltAsn.buff);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return CRYPT_SUCCESS;
}

#define X509_RSAPSS_ELEM_NUMBER 4
int32_t CRYPT_EAL_EncodeRsaPssAlgParam(const CRYPT_RSA_PssPara *rsaPssParam, uint8_t **buf, uint32_t *bufLen)
{
    BSL_ASN1_Buffer asnArr[X509_RSAPSS_ELEM_NUMBER] = {0};
    BSL_ASN1_TemplateItem rsapssTempl[] = {
        {BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | CRYPT_ASN1_CTX_SPECIFIC_TAG_RSAPSS_HASH,
            BSL_ASN1_FLAG_DEFAULT, 0},
        {BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | CRYPT_ASN1_CTX_SPECIFIC_TAG_RSAPSS_MASKGEN,
            BSL_ASN1_FLAG_DEFAULT, 0},
        {BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | CRYPT_ASN1_CTX_SPECIFIC_TAG_RSAPSS_SALTLEN,
            BSL_ASN1_FLAG_DEFAULT, 0},
        {BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | CRYPT_ASN1_CTX_SPECIFIC_TAG_RSAPSS_TRAILED,
            BSL_ASN1_FLAG_DEFAULT, 0},
    };
    BSL_ASN1_Template templ = {rsapssTempl, sizeof(rsapssTempl) / sizeof(rsapssTempl[0])};
    int32_t ret = EncodeHashAlg(rsaPssParam->mdId, &asnArr[0]);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    ret = EncodeMgfAlg(rsaPssParam->mgfId, &asnArr[1]);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }

    ret = EncodeSaltLen(rsaPssParam->saltLen, &asnArr[2]); // 2: saltLength
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }
    if (asnArr[0].len + asnArr[1].len + asnArr[2].len == 0) { // [0]:hash + [1]:mgf + [2]:salt all default
        return ret;
    }
    // 3 : trailed
    asnArr[3].tag = BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | CRYPT_ASN1_CTX_SPECIFIC_TAG_RSAPSS_TRAILED;
    ret = BSL_ASN1_EncodeTemplate(&templ, asnArr, X509_RSAPSS_ELEM_NUMBER, buf, bufLen);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
    }
EXIT:
    for (uint32_t i = 0; i < X509_RSAPSS_ELEM_NUMBER; i++) {
        BSL_SAL_Free(asnArr[i].buff);
    }
    return ret;
}
#endif // HITLS_CRYPTO_RSA
#endif // HITLS_CRYPTO_KEY_ENCODE

#ifdef HITLS_PKI_CMS_ENCRYPTDATA
#define HITLS_P7_SPECIFIC_ENCONTENTINFO_EXTENSION 0

/**
 * EncryptedContentInfo ::= SEQUENCE {
 *      contentType ContentType,
 *      contentEncryptionAlgorithm ContentEncryptionAlgorithmIdentifier,
 *      encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL
 * }
 *
 * https://datatracker.ietf.org/doc/html/rfc5652#section-6.1
 */

static BSL_ASN1_TemplateItem g_enContentInfoTempl[] = {
    /* ContentType */
    {BSL_ASN1_TAG_OBJECT_ID, 0, 0},
    /* ContentEncryptionAlgorithmIdentifier */
    {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 0}, // ContentEncryptionAlgorithmIdentifier
    {BSL_ASN1_TAG_OBJECT_ID, 0, 1},
    {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 1},
    {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, BSL_ASN1_FLAG_HEADERONLY, 2}, // derivation param
    {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 2}, // enc scheme
    {BSL_ASN1_TAG_OBJECT_ID, 0, 3}, // alg
    {BSL_ASN1_TAG_OCTETSTRING, 0, 3}, // iv
    /* encryptedContent */
    {BSL_ASN1_CLASS_CTX_SPECIFIC | HITLS_P7_SPECIFIC_ENCONTENTINFO_EXTENSION, BSL_ASN1_FLAG_OPTIONAL, 0},
};

typedef enum {
    HITLS_P7_ENC_CONTINFO_TYPE_IDX,
    HITLS_P7_ENC_CONTINFO_ENCALG_IDX,
    HITLS_P7_ENC_CONTINFO_DERIVE_PARAM_IDX,
    HITLS_P7_ENC_CONTINFO_SYMALG_IDX,
    HITLS_P7_ENC_CONTINFO_SYMIV_IDX,
    HITLS_P7_ENC_CONTINFO_ENCONTENT_IDX,
    HITLS_P7_ENC_CONTINFO_MAX_IDX,
} HITLS_P7_ENC_CONTINFO_IDX;

#define HITLS_P7_SPECIFIC_UNPROTECTEDATTRS_EXTENSION 1

/**
 * EncryptedData ::= SEQUENCE {
 *      version CMSVersion,
 *      encryptedContentInfo EncryptedContentInfo,
 *      unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL
 * }
 *
 * https://datatracker.ietf.org/doc/html/rfc5652#page-29
*/
static BSL_ASN1_TemplateItem g_encryptedDataTempl[] = {
    {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 0},
    /* version */
    {BSL_ASN1_TAG_INTEGER, 0, 1},
    /* EncryptedContentInfo */
    {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, BSL_ASN1_FLAG_HEADERONLY, 1},
    /* unprotectedAttrs */
    {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET | HITLS_P7_SPECIFIC_UNPROTECTEDATTRS_EXTENSION,
        BSL_ASN1_FLAG_OPTIONAL | BSL_ASN1_FLAG_HEADERONLY, 1},
};

typedef enum {
    HITLS_P7_ENCRYPTDATA_VERSION_IDX,
    HITLS_P7_ENCRYPTDATA_ENCRYPTINFO_IDX,
    HITLS_P7_ENCRYPTDATA_UNPROTECTEDATTRS_IDX,
    HITLS_P7_ENCRYPTDATA_MAX_IDX,
} HITLS_P7_ENCRYPTDATA_IDX;

static int32_t ParsePKCS7EncryptedContentInfo(CRYPT_EAL_LibCtx *libCtx, const char *attrName, BSL_Buffer *encode,
    const uint8_t *pwd, uint32_t pwdlen, BSL_Buffer *output)
{
    uint8_t *temp = encode->data;
    uint32_t tempLen = encode->dataLen;
    BSL_ASN1_Buffer asn1[HITLS_P7_ENC_CONTINFO_MAX_IDX] = {0};
    BSL_ASN1_Template templ = {g_enContentInfoTempl, sizeof(g_enContentInfoTempl) / sizeof(g_enContentInfoTempl[0])};
    int32_t ret = BSL_ASN1_DecodeTemplate(&templ, NULL, &temp, &tempLen, asn1, HITLS_P7_ENC_CONTINFO_MAX_IDX);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    BslCid cid = BSL_OBJ_GetCidFromOidBuff(asn1[HITLS_P7_ENC_CONTINFO_TYPE_IDX].buff,
        asn1[HITLS_P7_ENC_CONTINFO_TYPE_IDX].len);
    if (cid != BSL_CID_PKCS7_SIMPLEDATA) {
        BSL_ERR_PUSH_ERROR(CRYPT_DECODE_UNSUPPORTED_PKCS7_TYPE);
        return CRYPT_DECODE_UNSUPPORTED_PKCS7_TYPE;
    }
    cid = BSL_OBJ_GetCidFromOidBuff(asn1[HITLS_P7_ENC_CONTINFO_ENCALG_IDX].buff,
        asn1[HITLS_P7_ENC_CONTINFO_ENCALG_IDX].len);
    if (cid != BSL_CID_PBES2) {
        BSL_ERR_PUSH_ERROR(CRYPT_DECODE_UNSUPPORTED_ENCRYPT_TYPE);
        return CRYPT_DECODE_UNSUPPORTED_ENCRYPT_TYPE;
    }
    // parse sym alg id
    BslCid symId = BSL_OBJ_GetCidFromOidBuff(asn1[HITLS_P7_ENC_CONTINFO_SYMALG_IDX].buff,
        asn1[HITLS_P7_ENC_CONTINFO_SYMALG_IDX].len);
    if (symId == BSL_CID_UNKNOWN) {
        BSL_ERR_PUSH_ERROR(CRYPT_DECODE_UNKNOWN_OID);
        return CRYPT_DECODE_UNKNOWN_OID;
    }
    BSL_Buffer derivekeyData = {
        asn1[HITLS_P7_ENC_CONTINFO_DERIVE_PARAM_IDX].buff, asn1[HITLS_P7_ENC_CONTINFO_DERIVE_PARAM_IDX].len};
    BSL_Buffer ivData = {asn1[HITLS_P7_ENC_CONTINFO_SYMIV_IDX].buff, asn1[HITLS_P7_ENC_CONTINFO_SYMIV_IDX].len};
    BSL_Buffer enData = {asn1[HITLS_P7_ENC_CONTINFO_ENCONTENT_IDX].buff, asn1[HITLS_P7_ENC_CONTINFO_ENCONTENT_IDX].len};
    EncryptPara encPara = {.derivekeyData = &derivekeyData, .ivData = &ivData, .enData = &enData};
    BSL_Buffer pwdBuffer = {(uint8_t *)(uintptr_t)pwd, pwdlen};
    ret = CRYPT_DECODE_ParseEncDataAsn1(libCtx, attrName, symId, &encPara, &pwdBuffer, NULL, output);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
    }
    return ret;
}

int32_t CRYPT_EAL_ParseAsn1PKCS7EncryptedData(CRYPT_EAL_LibCtx *libCtx, const char *attrName, BSL_Buffer *encode,
    const uint8_t *pwd, uint32_t pwdlen, BSL_Buffer *output)
{
    if (encode == NULL || pwd == NULL || output == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (pwdlen > PWD_MAX_LEN) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    uint8_t *temp = encode->data;
    uint32_t tempLen = encode->dataLen;
    BSL_ASN1_Buffer asn1[HITLS_P7_ENCRYPTDATA_MAX_IDX] = {0};
    BSL_ASN1_Template templ = {g_encryptedDataTempl, sizeof(g_encryptedDataTempl) / sizeof(g_encryptedDataTempl[0])};
    int32_t ret = BSL_ASN1_DecodeTemplate(&templ, NULL, &temp, &tempLen, asn1, HITLS_P7_ENCRYPTDATA_MAX_IDX);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint32_t version = 0;
    ret = BSL_ASN1_DecodePrimitiveItem(&asn1[HITLS_P7_ENCRYPTDATA_VERSION_IDX], &version);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (version != 0 && version != 2) {
        BSL_ERR_PUSH_ERROR(CRYPT_DECODE_PKCS7_INVALIDE_ENCRYPTDATA_TYPE);
        return CRYPT_DECODE_PKCS7_INVALIDE_ENCRYPTDATA_TYPE;
    } else if (version == 0 && asn1[HITLS_P7_ENCRYPTDATA_UNPROTECTEDATTRS_IDX].buff != NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_DECODE_PKCS7_INVALIDE_ENCRYPTDATA_TYPE);
        return CRYPT_DECODE_PKCS7_INVALIDE_ENCRYPTDATA_TYPE;
    } else if (version == 2 && asn1[HITLS_P7_ENCRYPTDATA_UNPROTECTEDATTRS_IDX].buff == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_DECODE_PKCS7_INVALIDE_ENCRYPTDATA_TYPE);
        return CRYPT_DECODE_PKCS7_INVALIDE_ENCRYPTDATA_TYPE;
    }
    BSL_Buffer encryptInfo = {
        asn1[HITLS_P7_ENCRYPTDATA_ENCRYPTINFO_IDX].buff, asn1[HITLS_P7_ENCRYPTDATA_ENCRYPTINFO_IDX].len};
    ret = ParsePKCS7EncryptedContentInfo(libCtx, attrName, &encryptInfo, pwd, pwdlen, output);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
    }
    return ret;
}

/* Encode PKCS7-EncryptData：only support PBES2 + PBKDF2, the param check ref CheckEncodeParam. */
static int32_t EncodePKCS7EncryptedContentInfo(CRYPT_EAL_LibCtx *libCtx, const char *attrName, BSL_Buffer *data,
    const CRYPT_EncodeParam *encodeParam, BSL_Buffer *encode)
{
    CRYPT_Pbkdf2Param *pkcs7Param = (CRYPT_Pbkdf2Param *)encodeParam->param;
    BSL_ASN1_Buffer asn1[CRYPT_PKCS_ENCPRIKEY_MAX] = {0};

    int32_t ret = CRYPT_ENCODE_PkcsEncryptedBuff(libCtx, attrName, pkcs7Param, data, asn1);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    do {
        BslOidString *oidStr = BSL_OBJ_GetOID(BSL_CID_PKCS7_SIMPLEDATA);
        if (oidStr == NULL) {
            BSL_ERR_PUSH_ERROR(CRYPT_ERR_ALGID);
            ret = CRYPT_ERR_ALGID;
            break;
        }
        BSL_ASN1_Buffer p7asn[HITLS_P7_ENC_CONTINFO_MAX_IDX] = {
            {BSL_ASN1_TAG_OBJECT_ID, oidStr->octetLen, (uint8_t *)oidStr->octs},
            {asn1[CRYPT_PKCS_ENCPRIKEY_ENCALG_IDX].tag, asn1[CRYPT_PKCS_ENCPRIKEY_ENCALG_IDX].len,
                asn1[CRYPT_PKCS_ENCPRIKEY_ENCALG_IDX].buff},
            {asn1[CRYPT_PKCS_ENCPRIKEY_DERPARAM_IDX].tag, asn1[CRYPT_PKCS_ENCPRIKEY_DERPARAM_IDX].len,
                asn1[CRYPT_PKCS_ENCPRIKEY_DERPARAM_IDX].buff},
            {asn1[CRYPT_PKCS_ENCPRIKEY_SYMALG_IDX].tag, asn1[CRYPT_PKCS_ENCPRIKEY_SYMALG_IDX].len,
                asn1[CRYPT_PKCS_ENCPRIKEY_SYMALG_IDX].buff},
            {asn1[CRYPT_PKCS_ENCPRIKEY_SYMIV_IDX].tag, asn1[CRYPT_PKCS_ENCPRIKEY_SYMIV_IDX].len,
                asn1[CRYPT_PKCS_ENCPRIKEY_SYMIV_IDX].buff},
            {BSL_ASN1_CLASS_CTX_SPECIFIC | HITLS_P7_SPECIFIC_ENCONTENTINFO_EXTENSION,
                asn1[CRYPT_PKCS_ENCPRIKEY_ENCDATA_IDX].len, asn1[CRYPT_PKCS_ENCPRIKEY_ENCDATA_IDX].buff},
        };
        BSL_ASN1_Template templ = {
            g_enContentInfoTempl, sizeof(g_enContentInfoTempl) / sizeof(g_enContentInfoTempl[0])};
        ret = BSL_ASN1_EncodeTemplate(&templ, p7asn, HITLS_P7_ENC_CONTINFO_MAX_IDX, &encode->data, &encode->dataLen);
    } while (0);
    BSL_SAL_ClearFree(asn1[CRYPT_PKCS_ENCPRIKEY_DERPARAM_IDX].buff, asn1[CRYPT_PKCS_ENCPRIKEY_DERPARAM_IDX].len);
    BSL_SAL_ClearFree(asn1[CRYPT_PKCS_ENCPRIKEY_SYMIV_IDX].buff, asn1[CRYPT_PKCS_ENCPRIKEY_SYMIV_IDX].len);
    BSL_SAL_Free(asn1[CRYPT_PKCS_ENCPRIKEY_ENCDATA_IDX].buff);
    return ret;
}

int32_t CRYPT_EAL_EncodePKCS7EncryptDataBuff(CRYPT_EAL_LibCtx *libCtx, const char *attrName, BSL_Buffer *data,
    const void *encodeParam, BSL_Buffer *encode)
{
    if (data == NULL || encodeParam == NULL || encode == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    int32_t ret = CheckEncodeParam(encodeParam);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    BSL_Buffer contentInfo = {0};
    ret = EncodePKCS7EncryptedContentInfo(libCtx, attrName, data, encodeParam, &contentInfo);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint8_t version = 0;
    BSL_ASN1_Buffer asn1[HITLS_P7_ENCRYPTDATA_MAX_IDX] = {
        {BSL_ASN1_TAG_INTEGER, sizeof(version), &version},
        {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, contentInfo.dataLen, contentInfo.data},
        {0, 0, 0},
    };
    BSL_ASN1_Template templ = {g_encryptedDataTempl, sizeof(g_encryptedDataTempl) / sizeof(g_encryptedDataTempl[0])};
    BSL_Buffer tmp = {0};
    ret = BSL_ASN1_EncodeTemplate(&templ, asn1, HITLS_P7_ENCRYPTDATA_MAX_IDX, &tmp.data, &tmp.dataLen);
    BSL_SAL_Free(contentInfo.data);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    encode->data = tmp.data;
    encode->dataLen = tmp.dataLen;
    return ret;
}
#endif // HITLS_PKI_CMS_ENCRYPTDATA

#endif // HITLS_CRYPTO_CODECSKEY
