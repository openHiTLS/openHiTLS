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
#ifdef HITLS_PKI_X509

#include "hitls_x509_local.h"
#include <string.h>
#include "bsl_asn1_internal.h"
#include "bsl_sal.h"
#include "bsl_log_internal.h"
#include "hitls_pki_errno.h"
#include "crypt_errno.h"
#include "crypt_eal_pkey.h"
#include "bsl_obj_internal.h"
#include "bsl_err_internal.h"

#ifdef HITLS_BSL_PEM
#include "bsl_pem_internal.h"
#endif // HITLS_BSL_PEM

#include "crypt_codecskey.h"
#include "bsl_params.h"
#include "crypt_params_key.h"
#include "hitls_pki_utils.h"

void HITLS_X509_FreeParsedNameNode(HITLS_X509_NameNode *node)
{
    if (node == NULL) {
        return;
    }
    BSL_SAL_FREE(node->utf8Value.buff);
    BSL_SAL_Free(node);
}

int32_t HITLS_X509_AddDnNameLayer1(BslList *name)
{
    HITLS_X509_NameNode *node = BSL_SAL_Calloc(1, sizeof(HITLS_X509_NameNode));
    if (node == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    node->layer = 1;
    int32_t ret = BSL_LIST_AddElement(name, node, BSL_LIST_POS_END);
    if (ret != BSL_SUCCESS) {
        HITLS_X509_FreeNameNode(node);
    }
    return ret;
}

int32_t HITLS_X509_AddListItemDefault(void *item, uint32_t len, BSL_ASN1_List *list)
{
    void *node = BSL_SAL_Dump(item, len);
    if (node == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    int32_t ret = BSL_LIST_AddElement(list, node, BSL_LIST_POS_END);
    if (ret != BSL_SUCCESS) {
        BSL_SAL_Free(node);
    }
    return ret;
}

int32_t HITLS_X509_CmpExtByOid(const void *pExt, const void *pOid)
{
    const HITLS_X509_ExtEntry *ext = pExt;
    const BSL_ASN1_Buffer *oid = pOid;
    if (ext->extnId.len != oid->len) {
        return 1;
    }
    if (oid->len == 0) {
        return 0;
    }
    return memcmp(ext->extnId.buff, oid->buff, oid->len) == 0 ? 0 : 1;
}

#if defined(HITLS_PKI_X509_CRT_PARSE) || defined(HITLS_PKI_X509_CRL_PARSE) || defined(HITLS_PKI_X509_CSR_PARSE)
int32_t HITLS_X509_ParseTbsRawData(uint8_t *encode, uint32_t encodeLen, uint8_t **tbsRawData, uint32_t *tbsRawDataLen)
{
    uint8_t *temp = encode;
    uint32_t tempLen = encodeLen;
    uint32_t valLen;
    // x509
    int32_t ret = BSL_ASN1_DecodeTagLen(BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, &temp, &tempLen, &valLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint32_t len = tempLen;
    *tbsRawData = temp;
    // tbs
    ret = BSL_ASN1_DecodeTagLen(BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, &temp, &tempLen, &valLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    *tbsRawDataLen = len - tempLen + valLen;
    return ret;
}

static bool X509_SignAlgParamsMustBeOmitted(BslCid cid)
{
#ifdef HITLS_PKI_MTC
    if (cid == BSL_CID_MTC_PROOF || cid == BSL_CID_ALG_UNSIGNED) {
        return true;
    }
#endif
    /* RFC 9882 Sections 2 and 3.3: ML-DSA AlgorithmIdentifier
     * parameters MUST be omitted.
     */
    if (cid == BSL_CID_ML_DSA_44 || cid == BSL_CID_ML_DSA_65 || cid == BSL_CID_ML_DSA_87) {
        return true;
    }
    if ((cid >= BSL_CID_SLH_DSA_SHA2_128S && cid <= BSL_CID_SLH_DSA_SHAKE_256F) ||
        (cid >= BSL_CID_HASH_SLH_DSA_SHA2_128S_WITH_SHA256 &&
            cid <= BSL_CID_HASH_SLH_DSA_SHAKE_256F_WITH_SHAKE256)) {
        /* RFC 9814 Section 4: SLH-DSA signature AlgorithmIdentifier
         * parameters MUST be absent.
         */
        return true;
    }
    if (cid == BSL_CID_XMSS || cid == BSL_CID_XMSSMT || cid == BSL_CID_HSS_LMS) {
        return true;
    }
    if (cid >= BSL_CID_MLDSA44_RSA2048_PSS_SHA256 && cid <= BSL_CID_MLDSA87_ECDSA_P521_SHA512) {
        /* draft-ietf-lamps-cms-composite-sigs-05 Section 2: composite
         * signature AlgorithmIdentifier parameters MUST be absent.
         */
        return true;
    }
    return false;
}

int32_t HITLS_X509_ParseSignAlgInfo(BSL_ASN1_Buffer *algId, BSL_ASN1_Buffer *param, HITLS_X509_Asn1AlgId *x509Alg)
{
    int32_t ret = HITLS_PKI_SUCCESS;
    BslCid cid = BSL_OBJ_GetCidFromOidBuff(algId->buff, algId->len);
    if (cid == BSL_CID_UNKNOWN) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_ALG_OID);
        return HITLS_X509_ERR_ALG_OID;
    }
    if (X509_SignAlgParamsMustBeOmitted(cid) && param != NULL && param->tag != 0) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_SIGN_PARAM);
        return HITLS_X509_ERR_SIGN_PARAM;
    }
    if (cid != BSL_CID_RSASSAPSS && param != NULL && param->tag != 0 &&
        (param->tag != BSL_ASN1_TAG_NULL || param->len != 0)) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_SIGN_PARAM);
        return HITLS_X509_ERR_SIGN_PARAM;
    }
    if (cid == BSL_CID_RSASSAPSS) {
#ifdef HITLS_CRYPTO_RSA
        ret = CRYPT_EAL_ParseRsaPssAlgParam(param, &x509Alg->rsaPssParam);
        if (ret != BSL_SUCCESS) {
            return ret;
        }
#else
        (void)param;
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_ALG_UNSUPPORT);
        return HITLS_X509_ERR_ALG_UNSUPPORT;
#endif
    }
    x509Alg->algId = cid;
    return ret;
}
#endif

static uint8_t X509_ToLower(uint8_t c)
{
    if (c >= 'A' && c <= 'Z') {
        return c + ('a' - 'A');
    }
    return c;
}

static bool X509_IsSpace(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static void X509_StringCanon(BSL_ASN1_Buffer *utf8Val)
{
    bool preSpace = true;
    uint32_t writeIdx = 0;

    for (uint32_t readIdx = 0; readIdx < utf8Val->len; readIdx++) {
        uint8_t ch = utf8Val->buff[readIdx];
        if (X509_IsSpace(ch)) {
            if (!preSpace) {
                utf8Val->buff[writeIdx++] = (uint8_t)' ';
            }
            preSpace = true;
            continue;
        }
        utf8Val->buff[writeIdx++] = X509_ToLower(ch);
        preSpace = false;
    }
    if (writeIdx > 0 && utf8Val->buff[writeIdx - 1] == (uint8_t)' ') {
        writeIdx--;
    }
    utf8Val->len = writeIdx;
}

static int32_t X509_Asn1StringCanon(const BSL_ASN1_Buffer *in, BSL_ASN1_Buffer *out)
{
    int32_t ret = BSL_ASN1_ToUtf8String(in, out);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    X509_StringCanon(out);
    return ret;
}

int32_t HITLS_X509_ParseNameNode(BSL_ASN1_Buffer *asn, HITLS_X509_NameNode *node)
{
    uint8_t *temp = asn->buff;
    uint32_t tempLen = asn->len;
    if (tempLen == 0) {
        BSL_ERR_PUSH_ERROR(BSL_ASN1_ERR_DECODE_LEN);
        return BSL_ASN1_ERR_DECODE_LEN;
    }
    // parse oid
    if (*temp != BSL_ASN1_TAG_OBJECT_ID) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_NAME_OID);
        return HITLS_X509_ERR_NAME_OID;
    }

    int32_t ret = BSL_ASN1_DecodeItem(&temp, &tempLen, &node->nameType);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (tempLen == 0) {
        BSL_ERR_PUSH_ERROR(BSL_ASN1_ERR_DECODE_LEN);
        return BSL_ASN1_ERR_DECODE_LEN;
    }
    // parse string
#ifdef HITLS_PKI_MTC
    if (*temp == BSL_ASN1_TAG_RALATIVE_ID) {
        if (BSL_OBJ_GetCidFromOidBuff(node->nameType.buff, node->nameType.len) != BSL_CID_RDNA_TRUST_ANCHOR_ID) {
            BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_PARSE_STR);
            return HITLS_X509_ERR_PARSE_STR;
        }
    } else
#endif
    if (*temp != BSL_ASN1_TAG_UTF8STRING && *temp != BSL_ASN1_TAG_PRINTABLESTRING && *temp != BSL_ASN1_TAG_IA5STRING &&
        *temp != BSL_ASN1_TAG_TELETEXSTRING && *temp != BSL_ASN1_TAG_BMPSTRING &&
        *temp != BSL_ASN1_TAG_UNIVERSALSTRING) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_PARSE_STR);
        return HITLS_X509_ERR_PARSE_STR;
    }

    ret = BSL_ASN1_DecodeItem(&temp, &tempLen, &node->nameValue);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
#ifdef HITLS_PKI_MTC
    if (node->nameValue.tag == BSL_ASN1_TAG_RALATIVE_ID && node->nameValue.len == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_PARSE_STR);
        return HITLS_X509_ERR_PARSE_STR;
    }
#endif
    return ret;
}

int32_t HITLS_X509_ParseListAsnItem(uint32_t layer, BSL_ASN1_Buffer *asn, void *cbParam, BSL_ASN1_List *list)
{
    (void)cbParam;
    int32_t ret;
    HITLS_X509_NameNode *node = BSL_SAL_Calloc(1, sizeof(HITLS_X509_NameNode));
    if (node == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }

    if (layer == 1) {
        node->layer = 1;
    } else { // layer == 2
        node->layer = 2;
        ret = HITLS_X509_ParseNameNode(asn, node);
        if (ret != HITLS_PKI_SUCCESS) {
            goto ERR;
        }
#ifdef HITLS_PKI_MTC
        if (node->nameValue.tag == BSL_ASN1_TAG_RALATIVE_ID &&
            BSL_OBJ_GetCidFromOidBuff(node->nameType.buff, node->nameType.len) == BSL_CID_RDNA_TRUST_ANCHOR_ID) {
            node->utf8Value.buff = (uint8_t *)BSL_SAL_Dump(node->nameValue.buff, node->nameValue.len);
            if (node->utf8Value.buff == NULL) {
                ret = BSL_MALLOC_FAIL;
                goto ERR;
            }
            node->utf8Value.len = node->nameValue.len;
            node->utf8Value.tag = node->nameValue.tag;
        } else
#endif
        {
            ret = X509_Asn1StringCanon(&node->nameValue, &node->utf8Value);
            if (ret != HITLS_PKI_SUCCESS) {
                BSL_ERR_PUSH_ERROR(ret);
                goto ERR;
            }
        }
    }

    ret = BSL_LIST_AddElement(list, node, BSL_LIST_POS_END);
    if (ret != BSL_SUCCESS) {
        goto ERR;
    }
    return ret;
ERR:
    HITLS_X509_FreeParsedNameNode(node);
    return ret;
}

int32_t HITLS_X509_ParseNameList(BSL_ASN1_Buffer *name, BSL_ASN1_List *list)
{
    uint8_t expTag[] = {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE};
    BSL_ASN1_DecodeListParam listParam = {2, expTag};
#ifdef HITLS_BSL_ERR
    uint64_t beforeErrId = 0;
    (void)BSL_ERR_PeekLastErrorWithId(&beforeErrId);
#endif
    int32_t ret = BSL_ASN1_DecodeListItem(&listParam, name, HITLS_X509_ParseListAsnItem, NULL, list);
    if (ret != BSL_SUCCESS) {
        BSL_LIST_DeleteAll(list, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeParsedNameNode);
#ifdef HITLS_BSL_ERR
        uint64_t afterErrId = 0;
        (void)BSL_ERR_PeekLastErrorWithId(&afterErrId);
        if (afterErrId == beforeErrId) {
            BSL_ERR_PUSH_ERROR(ret);
        }
#endif
    }
    return ret;
}

#if defined(HITLS_PKI_X509_CRT_PARSE) || defined(HITLS_PKI_X509_CSR_PARSE) || defined(HITLS_PKI_X509_CRL)
int32_t HITLS_X509_ParseTime(BSL_ASN1_Buffer *before, BSL_ASN1_Buffer *after, HITLS_X509_ValidTime *time)
{
    int32_t ret = BSL_ASN1_DecodePrimitiveItem(before, &time->start);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    time->flag |= BSL_TIME_BEFORE_SET;
    if (before->tag == BSL_ASN1_TAG_UTCTIME) {
        time->flag |= BSL_TIME_BEFORE_IS_UTC;
    }
    // crl after time is optional
    if (after->tag != 0) {
        ret = BSL_ASN1_DecodePrimitiveItem(after, &time->end);
        if (ret != BSL_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        time->flag |= BSL_TIME_AFTER_SET;
        if (after->tag == BSL_ASN1_TAG_UTCTIME) {
            time->flag |= BSL_TIME_AFTER_IS_UTC;
        }
    }
    return ret;
}
#endif

#if defined(HITLS_PKI_X509_CSR_GEN) || defined(HITLS_PKI_X509_CRT_GEN) || defined(HITLS_PKI_X509_CRL_GEN)
static bool X509_CheckIsRsa(uint32_t algId)
{
    switch (algId) {
        case BSL_CID_RSA:
        case BSL_CID_MD5WITHRSA:
        case BSL_CID_SHA1WITHRSA:
        case BSL_CID_SHA224WITHRSAENCRYPTION:
        case BSL_CID_SHA256WITHRSAENCRYPTION:
        case BSL_CID_SHA384WITHRSAENCRYPTION:
        case BSL_CID_SHA512WITHRSAENCRYPTION:
        case BSL_CID_SM3WITHRSAENCRYPTION:
            return true;
        default:
            return false;
    }
}

int32_t HITLS_X509_EncodeSignAlgInfo(HITLS_X509_Asn1AlgId *x509Alg, BSL_ASN1_Buffer *asn)
{
    int32_t ret;
    BslOidString *oidStr = BSL_OBJ_GetOID(x509Alg->algId);
    if (oidStr == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_ALG_OID);
        return HITLS_X509_ERR_ALG_OID;
    }
    BSL_ASN1_Buffer asnArr[2] = {0};
    asnArr[0].buff = (uint8_t *)oidStr->octs;
    asnArr[0].len = oidStr->octetLen;
    asnArr[0].tag = BSL_ASN1_TAG_OBJECT_ID;
    if (x509Alg->algId == BSL_CID_RSASSAPSS) {
#ifdef HITLS_CRYPTO_RSA
        ret = CRYPT_EAL_EncodeRsaPssAlgParam(&(x509Alg->rsaPssParam), &asnArr[1].buff, &asnArr[1].len);
#else
        ret = HITLS_X509_ERR_ALG_UNSUPPORT;
#endif
        if (ret != BSL_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        asnArr[1].tag = BSL_ASN1_TAG_SEQUENCE | BSL_ASN1_TAG_CONSTRUCTED;
    } else if (X509_CheckIsRsa(x509Alg->algId)) {
        asnArr[1].buff = NULL;
        asnArr[1].len = 0;
        asnArr[1].tag = BSL_ASN1_TAG_NULL;
    } else {
        /**
         * RFC5758 sec 3.2 (ECDSA)
         * When the ecdsa-with-SHA224, ecdsa-with-SHA256, ecdsa-with-SHA384, or
         * ecdsa-with-SHA512 algorithm identifier appears in the algorithm field
         * as an AlgorithmIdentifier, the encoding MUST omit the parameters
         * field.
         *
         * RFC 9882 Sections 2 and 3.3 (ML-DSA)
         * The parameters field MUST be omitted when encoding an ML-DSA
         * AlgorithmIdentifier.
         *
         * Similar requirements apply to other PQC signature algorithms.
         */
        asnArr[1].buff = NULL;
        asnArr[1].len = 0;
        asnArr[1].tag = BSL_ASN1_TAG_ANY;
    }
    BSL_ASN1_TemplateItem algTempl[] = {
        {BSL_ASN1_TAG_OBJECT_ID, 0, 0},
        {BSL_ASN1_TAG_ANY, BSL_ASN1_FLAG_OPTIONAL | BSL_ASN1_FLAG_HEADERONLY, 0},
    };
    /* RFC 8017 Appendix A.2.3: RSASSA-PSS-params can be an explicitly
     * present empty SEQUENCE when all components use their DEFAULT values.
     */
    if (asnArr[1].tag != BSL_ASN1_TAG_ANY) {
        algTempl[1].flags &= (uint8_t)(~BSL_ASN1_FLAG_OPTIONAL);
    }
    BSL_ASN1_Template templ = {algTempl, sizeof(algTempl) / sizeof(algTempl[0])};
    // 2: alg + param
    ret = BSL_ASN1_EncodeTemplate(&templ, asnArr, 2, &(asn->buff), &(asn->len));
    BSL_SAL_FREE(asnArr[1].buff);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    asn->tag = BSL_ASN1_TAG_SEQUENCE | BSL_ASN1_TAG_CONSTRUCTED;
    return HITLS_PKI_SUCCESS;
}
#endif

#if defined(HITLS_PKI_X509_CSR_GEN) || defined(HITLS_PKI_X509_CRT_GEN) || defined(HITLS_PKI_X509_CRL_GEN) || \
    defined(HITLS_PKI_X509_VFY_LOCATION) || defined(HITLS_PKI_X509_CRT_AUTH) || defined(HITLS_PKI_INFO)
int32_t X509_EncodeRdName(BSL_ASN1_List *list, const BslListNode *rdnNode, BSL_ASN1_Buffer *asnBuf,
    const BslListNode **nextRdnNode)
{
    uint32_t maxCount = (BSL_LIST_COUNT(list) - 1) * 2; // 2: layer 1 and layer 2
    BSL_ASN1_Buffer *tmpBuf = BSL_SAL_Calloc(maxCount, sizeof(BSL_ASN1_Buffer));
    if (tmpBuf == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    uint32_t iter = 0;
    const BslListNode *nodeIt = BSL_LIST_GetNextNode(list, rdnNode);
    while (nodeIt != NULL) {
        HITLS_X509_NameNode *node = (HITLS_X509_NameNode *)BSL_LIST_GetData(nodeIt);
        if (node->layer == 1) {
            break;
        }
        tmpBuf[iter++] = node->nameType;
        tmpBuf[iter++] = node->nameValue;
        nodeIt = BSL_LIST_GetNextNode(list, nodeIt);
    }
    *nextRdnNode = nodeIt;

    BSL_ASN1_TemplateItem x509RdName[] = {
        {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 0},
            {BSL_ASN1_TAG_OBJECT_ID, 0, 1},
            {BSL_ASN1_TAG_ANY, 0, 1}
    };
    BSL_ASN1_Template templ = {x509RdName, sizeof(x509RdName) / sizeof(x509RdName[0])};
    int32_t ret = BSL_ASN1_EncodeListItem(BSL_ASN1_TAG_SET, iter / 2, &templ, tmpBuf, iter, asnBuf);
    BSL_SAL_Free(tmpBuf);
    return ret;
}

int32_t HITLS_X509_EncodeNameList(BSL_ASN1_List *list, BSL_ASN1_Buffer *name)
{
    int32_t ret;
    BSL_ASN1_TemplateItem x509Name[] = {{BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET, 0, 0}};
    BSL_ASN1_Template templ = {x509Name, 1};
    // (count + 1) / 2 : round up, the maximum number of set
    uint32_t maxCount = ((uint32_t)BSL_LIST_COUNT(list) + 1) / 2;
    BSL_ASN1_Buffer *asnBuf = BSL_SAL_Calloc(maxCount, sizeof(BSL_ASN1_Buffer));
    if (asnBuf == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    uint32_t iter = 0;
    for (const BslListNode *rdnNode = BSL_LIST_FirstNode(list); rdnNode != NULL;) {
        const BslListNode *nextRdnNode = NULL;
        ret = X509_EncodeRdName(list, rdnNode, &asnBuf[iter], &nextRdnNode);
        if (ret != HITLS_PKI_SUCCESS) {
            goto EXIT;
        }
        iter++;
        rdnNode = nextRdnNode;
    }

    ret = BSL_ASN1_EncodeListItem(BSL_ASN1_TAG_SEQUENCE, iter, &templ, asnBuf, iter, name);
EXIT:
    for (uint32_t index = 0; index < iter; index++) {
        BSL_SAL_Free(asnBuf[index].buff);
    }
    BSL_SAL_Free(asnBuf);
    return ret;
}
#endif

#if defined(HITLS_PKI_INFO_DN_HASH) || defined(HITLS_PKI_X509_VFY_LOCATION)
static HITLS_X509_NameNode *NameNodeDup(HITLS_X509_NameNode *node)
{
    HITLS_X509_NameNode *res = (HITLS_X509_NameNode *)BSL_SAL_Calloc(1, sizeof(HITLS_X509_NameNode));
    if (res == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return NULL;
    }
    res->layer = node->layer;

    if (node->nameType.len != 0) {
        res->nameType.tag = node->nameType.tag;
        res->nameType.len = node->nameType.len;
        res->nameType.buff = (uint8_t *)BSL_SAL_Calloc(1, node->nameType.len);
        if (res->nameType.buff == NULL) {
            HITLS_X509_FreeNameNode(res);
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            return NULL;
        }
        memcpy(res->nameType.buff, node->nameType.buff, node->nameType.len);
    }
    return res;
}

int32_t HITLS_X509_EncodeCanonNameList(BSL_ASN1_List *list, BSL_ASN1_Buffer *name)
{
    if (BSL_LIST_COUNT(list) == 0) {
        return HITLS_PKI_SUCCESS;
    }
    BslList *tmpList = BSL_LIST_Copy(list, (BSL_LIST_PFUNC_DUP)NameNodeDup, NULL);
    if (tmpList == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    int32_t ret;
    BslListNode *nodeOriIt = BSL_LIST_FirstNode(list);
    BslListNode *nodeIt = BSL_LIST_FirstNode(tmpList);
    while (nodeOriIt != NULL && nodeIt != NULL) {
        HITLS_X509_NameNode *nodeOri = (HITLS_X509_NameNode *)BSL_LIST_GetData(nodeOriIt);
        HITLS_X509_NameNode *node = (HITLS_X509_NameNode *)BSL_LIST_GetData(nodeIt);
        if (nodeOri->nameValue.len != 0 && nodeOri->nameValue.buff != NULL) {
            ret = X509_Asn1StringCanon(&nodeOri->nameValue, &node->nameValue);
            if (ret != BSL_SUCCESS) {
                BSL_ERR_PUSH_ERROR(ret);
                BSL_LIST_FREE(tmpList, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeNameNode);
                return ret;
            }
        }
        nodeOriIt = BSL_LIST_GetNextNode(list, nodeOriIt);
        nodeIt = BSL_LIST_GetNextNode(tmpList, nodeIt);
    }
    ret = HITLS_X509_EncodeNameList(tmpList, name);
    BSL_LIST_FREE(tmpList, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeNameNode);
    return ret;
}
#endif

#ifdef HITLS_BSL_PEM
static void X509_GetPemSymbol(bool isCert, BSL_PEM_Symbol *symbol)
{
    if (isCert) {
        symbol->head = BSL_PEM_CERT_BEGIN_STR;
        symbol->tail = BSL_PEM_CERT_END_STR;
    } else {
        symbol->head = BSL_PEM_CRL_BEGIN_STR;
        symbol->tail = BSL_PEM_CRL_END_STR;
    }
}
#endif // HITLS_BSL_PEM

static int32_t X509_ParseAndAddRes(CRYPT_EAL_LibCtx *libCtx, const char *attrName, BSL_Buffer *asn1Buf,
    X509_ParseFuncCbk *parseFun, HITLS_X509_List *list)
{
    void *res = NULL;
    if (parseFun->x509ProviderNew != NULL) {
        res = parseFun->x509ProviderNew(libCtx, attrName);
    } else if (parseFun->x509New != NULL) {
        res = parseFun->x509New();
    }
    if (res == NULL) {
        BSL_SAL_FREE(asn1Buf->data); // must free asn1Buf.data.
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    int32_t ret = parseFun->asn1Parse(asn1Buf->data, asn1Buf->dataLen, res);
    if (ret != HITLS_PKI_SUCCESS) {
        parseFun->x509Free(res); // The asn1Buf.data is taken over by res->rawData.
        return ret;
    }
    ret = BSL_LIST_AddElement(list, res, BSL_LIST_POS_END);
    if (ret != BSL_SUCCESS) {
        parseFun->x509Free(res);
        return ret;
    }
    return HITLS_PKI_SUCCESS;
}

static int32_t HITLS_X509_ParseAsn1(CRYPT_EAL_LibCtx *libCtx, const char *attrName, const BSL_Buffer *encode,
    X509_ParseFuncCbk *parseFun, HITLS_X509_List *list)
{
    uint8_t *data = encode->data;
    uint32_t dataLen = encode->dataLen;
    while (dataLen > 0) {
        uint32_t elemLen = dataLen;
        int32_t ret = BSL_ASN1_GetCompleteLen(data, &elemLen);
        if (ret != BSL_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        BSL_Buffer asn1Buf = {data, elemLen};
        asn1Buf.data = BSL_SAL_Dump(data, elemLen);
        if (asn1Buf.data == NULL) {
            BSL_ERR_PUSH_ERROR(BSL_DUMP_FAIL);
            return BSL_DUMP_FAIL;
        }
        ret = X509_ParseAndAddRes(libCtx, attrName, &asn1Buf, parseFun, list);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret; // asn1Buf.data has beed freed in X509_ParseAndAddRes.
        }
        data += elemLen;
        dataLen -= elemLen;
    }
    return HITLS_PKI_SUCCESS;
}

#ifdef HITLS_BSL_PEM
typedef struct {
    uint64_t entryId;
    bool valid;
} X509PemErrSnapshot;

static void X509PemErrSave(X509PemErrSnapshot *snap)
{
    snap->entryId = 0;
    snap->valid = false;
#ifdef HITLS_BSL_ERR
    int32_t err = BSL_ERR_PeekLastErrorWithId(&snap->entryId);
    snap->valid = (err == BSL_SUCCESS || snap->entryId != 0u);
#endif
}

static void X509PemErrRestore(const X509PemErrSnapshot *snap)
{
    if (!snap->valid) {
        return;
    }
#ifdef HITLS_BSL_ERR
    uint64_t prevId = UINT64_MAX;
    for (;;) {
        uint64_t curId = 0;
        int32_t curErr = BSL_ERR_PeekLastErrorWithId(&curId);
        if (curErr == BSL_SUCCESS || curId == 0u || curId <= snap->entryId || curId >= prevId) {
            break;
        }
        prevId = curId;
        (void)BSL_ERR_GetLastError();
    }
#endif
}

static bool X509PemHasHeader(const char *buf, uint32_t bufLen, const char *head)
{
    if (buf == NULL || head == NULL) {
        return false;
    }
    size_t headLen = strlen(head);
    if (headLen == 0 || bufLen < headLen) {
        return false;
    }
    for (uint32_t i = 0; i + headLen <= bufLen; i++) {
        if (memcmp(buf + i, head, headLen) == 0) {
            return true;
        }
    }
    return false;
}

static int32_t HITLS_X509_ParsePem(CRYPT_EAL_LibCtx *libCtx, const char *attrName, const BSL_Buffer *encode,
    bool isCert, X509_ParseFuncCbk *parseFun, HITLS_X509_List *list)
{
    char *nextEncode = (char *)(encode->data);
    uint32_t nextEncodeLen = encode->dataLen;
    BSL_PEM_Symbol symbol = {0};
    X509_GetPemSymbol(isCert, &symbol);
    X509PemErrSnapshot errSnap;
    X509PemErrSave(&errSnap);
    while (nextEncodeLen > 0) {
        while (nextEncodeLen > 0 &&
            (*nextEncode == ' ' || *nextEncode == '\t' || *nextEncode == '\r' || *nextEncode == '\n')) {
            nextEncode++;
            nextEncodeLen--;
        }
        if (nextEncodeLen == 0) {
            break;
        }
        if (!X509PemHasHeader(nextEncode, nextEncodeLen, symbol.head)) {
            break;
        }
        BSL_Buffer asn1Buf = {0};
        int32_t ret = BSL_PEM_DecodePemToAsn1(&nextEncode, &nextEncodeLen, &symbol, &(asn1Buf.data),
            &(asn1Buf.dataLen));
        if (ret != BSL_SUCCESS) {
            return ret;
        }
        ret = X509_ParseAndAddRes(libCtx, attrName, &asn1Buf, parseFun, list);
        if (ret != HITLS_PKI_SUCCESS) { // asn1Buf.data has beed freed in X509_ParseAndAddRes.
            return ret;
        }
    }
    if (BSL_LIST_COUNT(list) == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_PARSE_NO_ELEMENT);
        return HITLS_X509_ERR_PARSE_NO_ELEMENT;
    }
    X509PemErrRestore(&errSnap);
    return HITLS_PKI_SUCCESS;
}
#endif // HITLS_BSL_PEM

int32_t HITLS_X509_ParseX509(CRYPT_EAL_LibCtx *libCtx, const char *attrName, int32_t format, const BSL_Buffer *encode,
    bool isCert, X509_ParseFuncCbk *parseFun, HITLS_X509_List *list)
{
    (void)isCert;
    bool isUnknown = false;
#ifdef HITLS_BSL_PEM
    bool isPem = false;
    if (format == BSL_FORMAT_UNKNOWN) {
        isUnknown = true;
        isPem = BSL_PEM_IsPemFormat((char *)(encode->data), encode->dataLen);
    }
    if (isPem || format == BSL_FORMAT_PEM) {
        return HITLS_X509_ParsePem(libCtx, attrName, encode, isCert, parseFun, list);
    }
#endif
    if (isUnknown || format == BSL_FORMAT_ASN1) {
        return HITLS_X509_ParseAsn1(libCtx, attrName, encode, parseFun, list);
    }
    BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_FORMAT_UNSUPPORT);
    return HITLS_X509_ERR_FORMAT_UNSUPPORT;
}

int32_t HITLS_X509_ParseBundleBuff(void *libCtx, const char *attrName, int32_t format, const BSL_Buffer *encode,
    X509_ParseFuncCbk *cbk, bool isCert, uint32_t objSize, HITLS_X509_List **list)
{
    if (encode == NULL || encode->data == NULL || encode->dataLen == 0 || list == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
        return HITLS_X509_ERR_INVALID_PARAM;
    }
    HITLS_X509_List *tmpList = BSL_LIST_New(objSize);
    if (tmpList == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    int32_t ret = HITLS_X509_ParseX509(libCtx, attrName, format, encode, isCert, cbk, tmpList);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_LIST_FREE(tmpList, (BSL_LIST_PFUNC_FREE)cbk->x509Free);
        return ret;
    }
    *list = tmpList;
    return HITLS_PKI_SUCCESS;
}

#ifdef HITLS_PKI_X509_VFY
static int32_t X509_NodeNameCompare(BSL_ASN1_Buffer *src, BSL_ASN1_Buffer *dest)
{
    if (src->tag != dest->tag) {
        return 1;
    }
    if (src->len != dest->len) {
        return 1;
    }
    if (src->len == 0) {
        return 0;
    }
    return memcmp(src->buff, dest->buff, dest->len);
}

static int32_t X509_GetCanonNameValue(const HITLS_X509_NameNode *node, BSL_ASN1_Buffer *canon, bool *needFree)
{
    /* Return either shared immutable storage or a temporary canonical buffer. */
    *needFree = false;
    if (node->layer == 1) {
        *canon = node->nameValue;
        return HITLS_PKI_SUCCESS;
    }

    /* Parsed nodes should already carry cached canonical UTF-8. */
    if (node->utf8Value.tag != 0) {
        *canon = node->utf8Value;
        return HITLS_PKI_SUCCESS;
    }

    /*
     * Keep a read-only compatibility fallback for callers that compare
     * non-parsed/manual nodes without precomputed canonical storage.
     */
    int32_t ret = X509_Asn1StringCanon(&node->nameValue, canon);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    *needFree = true;
    return HITLS_PKI_SUCCESS;
}

static int32_t X509_NodeNameValueCompare(HITLS_X509_NameNode *nodeOri, HITLS_X509_NameNode *node)
{
    BSL_ASN1_Buffer canonOri = {0};
    BSL_ASN1_Buffer canon = {0};
    bool freeCanonOri = false;
    bool freeCanon = false;
    int32_t ret = 1;

    // quick comparison
    if (X509_NodeNameCompare(&nodeOri->nameValue, &node->nameValue) == 0) {
        return 0;
    }
    if (X509_GetCanonNameValue(nodeOri, &canonOri, &freeCanonOri) != BSL_SUCCESS ||
        X509_GetCanonNameValue(node, &canon, &freeCanon) != BSL_SUCCESS) {
        goto EXIT;
    }
    ret = X509_NodeNameCompare(&canonOri, &canon);

EXIT:
    if (freeCanonOri) {
        BSL_SAL_FREE(canonOri.buff);
    }
    if (freeCanon) {
        BSL_SAL_FREE(canon.buff);
    }
    return ret;
}

static int32_t X509_NodeCompare(BSL_ASN1_Buffer *buffOri, BSL_ASN1_Buffer *buff)
{
    if (buffOri->tag != buff->tag) {
        return 1;
    }
    if (buffOri->len != buff->len) {
        return 1;
    }
    if (buffOri->len == 0) {
        return 0;
    }
    return memcmp(buffOri->buff, buff->buff, buff->len);
}

int32_t HITLS_X509_CmpNameNode(BSL_ASN1_List *nameOri, BSL_ASN1_List *name)
{
    BslListNode *nodeOriIt = BSL_LIST_FirstNode(nameOri);
    BslListNode *nodeIt = BSL_LIST_FirstNode(name);
    while (nodeOriIt != NULL || nodeIt != NULL) {
        HITLS_X509_NameNode *nodeOri = (HITLS_X509_NameNode *)BSL_LIST_GetData(nodeOriIt);
        HITLS_X509_NameNode *node = (HITLS_X509_NameNode *)BSL_LIST_GetData(nodeIt);
        if (nodeOri == NULL || node == NULL) {
            return 1;
        }
        if (X509_NodeCompare(&nodeOri->nameType, &node->nameType) != 0) {
            return 1;
        }
        if (nodeOri->layer != node->layer) {
            return 1;
        }
        if (X509_NodeNameValueCompare(nodeOri, node) != 0) {
            return 1;
        }
        nodeOriIt = BSL_LIST_GetNextNode(nameOri, nodeOriIt);
        nodeIt = BSL_LIST_GetNextNode(name, nodeIt);
    }
    return 0;
}
#endif // HITLS_PKI_X509_VFY

#ifdef HITLS_CRYPTO_RSA
/**
 * RFC 4055 section 3.3
 *
 * The key is identified by the id-RSASSA-PSS signature algorithm identifier, but the parameters field is
 * absent.  In this case no parameter validation is needed.
 * The key is identified by the id-RSASSA-PSS signature algorithm identifier and the parameters are present.
 * In this case all parameters in the signature structure algorithm identifier MUST match the parameters
 * in the key structure algorithm identifier except the saltLength field.  The saltLength field in the
 * signature parameters MUST be greater or equal to that in the key parameters field.
 */
static int32_t X509_CheckPssParam(CRYPT_EAL_PkeyCtx *key, int32_t algId, const CRYPT_RSA_PssPara *rsaPssParam)
{
    if (algId != BSL_CID_RSASSAPSS) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_MD_NOT_MATCH);
        return HITLS_X509_ERR_MD_NOT_MATCH;
    }
    int32_t mdId;
    int32_t ret = CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_GET_RSA_MD, &mdId, sizeof(mdId));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (mdId == CRYPT_MD_MAX) {
        /* If the hash algorithm is unknown, no pss parameter is specified in key. */
        return HITLS_PKI_SUCCESS;
    }
    if (mdId != (int32_t)rsaPssParam->mdId) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_MD_NOT_MATCH);
        return HITLS_X509_ERR_MD_NOT_MATCH;
    }
    int32_t mgfId;
    ret = CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_GET_RSA_MGF, &mgfId, sizeof(mgfId));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (mgfId != (int32_t)rsaPssParam->mgfId) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_MGF_NOT_MATCH);
        return HITLS_X509_ERR_MGF_NOT_MATCH;
    }
    int32_t saltLen;
    ret = CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_GET_RSA_SALTLEN, &saltLen, sizeof(int32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (rsaPssParam->saltLen < saltLen) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_PSS_SALTLEN);
        return HITLS_X509_ERR_PSS_SALTLEN;
    }
    return HITLS_PKI_SUCCESS;
}
#endif // HITLS_CRYPTO_RSA

#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) || defined(HITLS_CRYPTO_COMPOSITE_KEM) || \
    defined(HITLS_CRYPTO_MLDSA) || defined(HITLS_CRYPTO_SLH_DSA)
static int32_t X509_CheckSignAlgProfile(CRYPT_EAL_PkeyCtx *pubKey, int32_t signAlgId)
{
    int32_t paraId = BSL_CID_UNKNOWN;
    int32_t ret = CRYPT_EAL_PkeyCtrl(pubKey, CRYPT_CTRL_GET_PARAID, &paraId, sizeof(paraId));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (paraId != signAlgId) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH);
        return HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH;
    }
    return HITLS_PKI_SUCCESS;
}
#endif

int32_t HITLS_X509_CheckAlg(CRYPT_EAL_PkeyCtx *pubkey, const HITLS_X509_Asn1AlgId *subAlg)
{
    int32_t pubKeyId = CRYPT_EAL_PkeyGetId(pubkey);
    if (pubKeyId == CRYPT_PKEY_MAX) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_VFY_GET_SIGNID);
        return HITLS_X509_ERR_VFY_GET_SIGNID;
    }
    if (pubKeyId == CRYPT_PKEY_RSA) {
#ifdef HITLS_CRYPTO_RSA
        int32_t pad;
        int32_t ret = CRYPT_EAL_PkeyCtrl(pubkey, CRYPT_CTRL_GET_RSA_PADDING, &pad, sizeof(pad));
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        if (pad == (int32_t)CRYPT_EMSA_PSS) {
            return X509_CheckPssParam(pubkey, subAlg->algId, &subAlg->rsaPssParam);
        }
#else
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_ALG_UNSUPPORT);
        return HITLS_X509_ERR_ALG_UNSUPPORT;
#endif
    }
    BslCid subSignAlg = BSL_OBJ_GetAsymAlgIdFromSignId(subAlg->algId);
    if (subSignAlg == BSL_CID_UNKNOWN) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_VFY_GET_SIGNID);
        return HITLS_X509_ERR_VFY_GET_SIGNID;
    }
    if (pubKeyId != (int32_t)subSignAlg) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH);
        return HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH;
    }
#ifdef HITLS_CRYPTO_MLDSA
    if (pubKeyId == CRYPT_PKEY_ML_DSA) {
        return X509_CheckSignAlgProfile(pubkey, subAlg->algId);
    }
#endif
#ifdef HITLS_CRYPTO_SLH_DSA
    if (pubKeyId == CRYPT_PKEY_SLH_DSA) {
        return X509_CheckSignAlgProfile(pubkey, subAlg->algId);
    }
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) || defined(HITLS_CRYPTO_COMPOSITE_KEM)
    if (pubKeyId == CRYPT_PKEY_COMPOSITE) {
        return X509_CheckSignAlgProfile(pubkey, subAlg->algId);
    }
#endif
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_X509_CheckSignAlgConsistency(const HITLS_X509_Asn1AlgId *inner, const HITLS_X509_Asn1AlgId *outer)
{
    if (inner->algId != outer->algId) {
        return HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH;
    }
#ifdef HITLS_CRYPTO_RSA
    if (inner->algId == BSL_CID_RSASSAPSS) {
        if (inner->rsaPssParam.mdId != outer->rsaPssParam.mdId ||
            inner->rsaPssParam.mgfId != outer->rsaPssParam.mgfId ||
            inner->rsaPssParam.saltLen != outer->rsaPssParam.saltLen) {
            return HITLS_X509_ERR_VFY_SIGNALG_NOT_MATCH;
        }
    }
#endif
    return HITLS_PKI_SUCCESS;
}

#if defined(HITLS_PKI_X509_CRT_GEN) || defined(HITLS_PKI_X509_CRL_GEN) || defined(HITLS_PKI_X509_CSR_GEN)
int32_t HITLS_X509_SignAsn1Data(CRYPT_EAL_PkeyCtx *priv, CRYPT_MD_AlgId mdId, BSL_ASN1_Buffer *asn1Buff,
    BSL_Buffer *rawSignBuff, BSL_ASN1_BitString *sign)
{
    BSL_ASN1_TemplateItem templItem = {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 0};
    BSL_ASN1_Template templ = {&templItem, 1};

    int32_t ret = BSL_ASN1_EncodeTemplate(&templ, asn1Buff, 1, &rawSignBuff->data, &rawSignBuff->dataLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    sign->len = CRYPT_EAL_PkeyGetSignLen(priv);
    sign->buff = (uint8_t *)BSL_SAL_Malloc(sign->len);
    if (sign->buff == NULL) {
        sign->len = 0;
        BSL_SAL_FREE(rawSignBuff->data);
        rawSignBuff->dataLen = 0;
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    ret = CRYPT_EAL_PkeySign(priv, mdId, rawSignBuff->data, rawSignBuff->dataLen, sign->buff, &sign->len);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_FREE(sign->buff);
        sign->len = 0;
        BSL_SAL_FREE(rawSignBuff->data);
        rawSignBuff->dataLen = 0;
    }

    return ret;
}
#endif

int32_t X509_GetHashId(const HITLS_X509_Asn1AlgId *alg, int32_t *hashId)
{
    int32_t ret = OBJ_GetHashIdFromSignId(alg->algId, hashId);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    if (alg->algId == BSL_CID_RSASSAPSS) {
        *hashId = alg->rsaPssParam.mdId;
    }
    return BSL_SUCCESS;
}

#if defined(HITLS_CRYPTO_RSA) || defined(HITLS_CRYPTO_SM2)
int32_t HITLS_X509_CtrlAlgInfo(CRYPT_EAL_PkeyCtx *pubKey, int32_t hashId, const HITLS_X509_Asn1AlgId *alg)
{
#ifndef HITLS_CRYPTO_RSA
    (void)hashId;
#endif
    switch (alg->algId) {
#ifdef HITLS_CRYPTO_RSA
        case BSL_CID_RSA: // for support rsa with pkcs1 padding.
        case BSL_CID_MD5WITHRSA:
        case BSL_CID_SHA1WITHRSA:
        case BSL_CID_SHA224WITHRSAENCRYPTION:
        case BSL_CID_SHA256WITHRSAENCRYPTION:
        case BSL_CID_SHA384WITHRSAENCRYPTION:
        case BSL_CID_SHA512WITHRSAENCRYPTION:
        case BSL_CID_SM3WITHRSAENCRYPTION:
            return CRYPT_EAL_PkeyCtrl(pubKey, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &hashId, sizeof(hashId));
        case BSL_CID_RSASSAPSS: {
            BSL_Param param[4] = {
                {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32,
                    (void *)(uintptr_t)&alg->rsaPssParam.mdId, sizeof(alg->rsaPssParam.mdId), 0},
                {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, (void *)(uintptr_t)&alg->rsaPssParam.mgfId,
                    sizeof(alg->rsaPssParam.mgfId), 0},
                {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, (void *)(uintptr_t)&alg->rsaPssParam.saltLen,
                    sizeof(alg->rsaPssParam.saltLen), 0},
                BSL_PARAM_END
            };
            return CRYPT_EAL_PkeyCtrl(pubKey, CRYPT_CTRL_SET_RSA_EMSA_PSS, param, 0);
        }
#endif
#ifdef HITLS_CRYPTO_SM2
        case BSL_CID_SM2DSAWITHSM3:
            if (alg->sm2UserId.data != NULL) {
                return CRYPT_EAL_PkeyCtrl(pubKey, CRYPT_CTRL_SET_SM2_USER_ID, alg->sm2UserId.data,
                    alg->sm2UserId.dataLen);
            }
            return HITLS_PKI_SUCCESS;
#endif
        default:
            return HITLS_PKI_SUCCESS;
    }
}
#endif

#if defined(HITLS_CRYPTO_MLDSA) || defined(HITLS_CRYPTO_SLH_DSA) || defined(HITLS_CRYPTO_COMPOSITE_SIGN)
int32_t X509_NormalizePqcOperationState(CRYPT_EAL_PkeyCtx *key, CRYPT_PKEY_AlgId keyAlgId,
    BslCid signAlgId)
{
    int32_t fixedMdId = BSL_CID_UNKNOWN;
#ifdef HITLS_CRYPTO_SLH_DSA
    if (keyAlgId == CRYPT_PKEY_SLH_DSA) {
        int32_t ret = OBJ_GetHashIdFromSignId(signAlgId, &fixedMdId);
        if (ret != BSL_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    }
#else
    (void)signAlgId;
#endif
    int32_t ret;
    if (keyAlgId != CRYPT_PKEY_COMPOSITE && fixedMdId == BSL_CID_UNKNOWN) {
        int32_t disabled = 0;
        ret = CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_SET_PREHASH_MODE, &disabled, sizeof(disabled));
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    }
    ret = CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_SET_CTX_INFO, NULL, 0);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
#ifdef HITLS_CRYPTO_MLDSA
    if (keyAlgId == CRYPT_PKEY_ML_DSA) {
        int32_t disabled = 0;
        ret = CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_SET_MLDSA_MUMSG_FLAG, &disabled, sizeof(disabled));
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    }
#endif
    return HITLS_PKI_SUCCESS;
}

#endif

int32_t HITLS_X509_PrepareVerifyKey(CRYPT_EAL_PkeyCtx *verifyKey, int32_t hashId,
    const HITLS_X509_Asn1AlgId *alg)
{
#ifdef HITLS_CRYPTO_HSS_LMS
    if (CRYPT_EAL_PkeyGetId(verifyKey) == CRYPT_PKEY_HSS_LMS) {
        int32_t ret = HITLS_X509_CheckAlg(verifyKey, alg);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
    }
#endif
#if defined(HITLS_CRYPTO_MLDSA) || defined(HITLS_CRYPTO_SLH_DSA) || defined(HITLS_CRYPTO_COMPOSITE_SIGN)
    CRYPT_PKEY_AlgId keyAlgId = CRYPT_EAL_PkeyGetId(verifyKey);
    if (keyAlgId == CRYPT_PKEY_ML_DSA || keyAlgId == CRYPT_PKEY_SLH_DSA ||
        keyAlgId == CRYPT_PKEY_COMPOSITE) {
        int32_t ret = HITLS_X509_CheckAlg(verifyKey, alg);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
        ret = X509_NormalizePqcOperationState(verifyKey, keyAlgId, alg->algId);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
    }
#endif

#if defined(HITLS_CRYPTO_RSA) || defined(HITLS_CRYPTO_SM2)
    int32_t ret = HITLS_X509_CtrlAlgInfo(verifyKey, hashId, alg);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
#else
    (void)verifyKey;
    (void)hashId;
    (void)alg;
#endif
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_X509_CheckSignature(const CRYPT_EAL_PkeyCtx *pubKey, uint8_t *rawData, uint32_t rawDataLen,
    const HITLS_X509_Asn1AlgId *alg, const BSL_ASN1_BitString *signature)
{
    if (signature->unusedBits != 0) {
        BSL_ERR_PUSH_ERROR(BSL_ASN1_ERR_DECODE_BIT_STRING);
        return BSL_ASN1_ERR_DECODE_BIT_STRING;
    }
    int32_t hashId = BSL_CID_UNKNOWN;
    int32_t ret = X509_GetHashId(alg, &hashId);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_VFY_GET_HASHID);
        return HITLS_X509_ERR_VFY_GET_HASHID;
    }
    CRYPT_EAL_PkeyCtx *verifyPubKey = CRYPT_EAL_PkeyDupCtx(pubKey);
    if (verifyPubKey == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_VFY_DUP_PUBKEY);
        return HITLS_X509_ERR_VFY_DUP_PUBKEY;
    }
    ret = HITLS_X509_PrepareVerifyKey(verifyPubKey, hashId, alg);
    if (ret != HITLS_PKI_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(verifyPubKey);
        return ret;
    }
    ret = CRYPT_EAL_PkeyVerify(verifyPubKey, hashId, rawData, rawDataLen, signature->buff, signature->len);
    CRYPT_EAL_PkeyFreeCtx(verifyPubKey);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
    }
    return ret;
}

#ifdef HITLS_PKI_X509_VFY
static int32_t X509_CheckAuthCertIssuer(BslList *authCertIssue, BSL_ASN1_List *issueName)
{
    HITLS_X509_GeneralName *name = NULL;
    for (BslListNode *node = BSL_LIST_FirstNode(authCertIssue); node != NULL;
        node = BSL_LIST_GetNextNode(authCertIssue, node)) {
        HITLS_X509_GeneralName *tmp = (HITLS_X509_GeneralName *)BSL_LIST_GetData(node);
        if (tmp->type == HITLS_X509_GN_DNNAME) {
            name = tmp;
            break;
        }
    }
    if (name == NULL) {
        return HITLS_X509_ERR_VFY_AKI_SKI_NOT_MATCH;
    }
    return HITLS_X509_CmpNameNode((BslList *)(uintptr_t)name->value.data, issueName);
}

int32_t HITLS_X509_CheckAki(HITLS_X509_Ext *issueExt, HITLS_X509_Ext *subjectExt, BSL_ASN1_List *issueName,
    BSL_ASN1_Buffer *serialNum)
{
    HITLS_X509_ExtAki aki = {0};
    HITLS_X509_ExtSki ski = {0};
    int32_t ret = X509_ExtCtrl(issueExt, HITLS_X509_EXT_GET_SKI, (void *)&ski, sizeof(HITLS_X509_ExtSki));
    if (ret != HITLS_PKI_SUCCESS && ret != HITLS_X509_ERR_EXT_NOT_FOUND) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (ret == HITLS_X509_ERR_EXT_NOT_FOUND) {
        return HITLS_PKI_SUCCESS;
    }
    ret = X509_ExtCtrl(subjectExt, HITLS_X509_EXT_GET_AKI, (void *)&aki, sizeof(HITLS_X509_ExtAki));
    if (ret != HITLS_PKI_SUCCESS && ret != HITLS_X509_ERR_EXT_NOT_FOUND) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (ret == HITLS_X509_ERR_EXT_NOT_FOUND) {
        return HITLS_PKI_SUCCESS;
    }
    if (aki.kid.dataLen != 0 && aki.kid.data != NULL) {
        if (ski.kid.dataLen != aki.kid.dataLen || memcmp(ski.kid.data, aki.kid.data, ski.kid.dataLen) != 0) {
            HITLS_X509_ClearAuthorityKeyId(&aki);
            BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_VFY_AKI_SKI_NOT_MATCH);
            return HITLS_X509_ERR_VFY_AKI_SKI_NOT_MATCH;
        }
    }
    if (aki.issuerName != NULL) {
        ret = X509_CheckAuthCertIssuer(aki.issuerName, issueName);
        HITLS_X509_ClearAuthorityKeyId(&aki);
        if (ret != HITLS_PKI_SUCCESS) {
            BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_VFY_AKI_SKI_NOT_MATCH);
            return HITLS_X509_ERR_VFY_AKI_SKI_NOT_MATCH;
        }
    }
    if (aki.serialNum.dataLen != 0 && aki.serialNum.data != NULL) {
        if (aki.serialNum.dataLen != serialNum->len ||
            memcmp(aki.serialNum.data, serialNum->buff, aki.serialNum.dataLen) != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_VFY_AKI_SKI_NOT_MATCH);
            return HITLS_X509_ERR_VFY_AKI_SKI_NOT_MATCH;
        }
    }

    return HITLS_PKI_SUCCESS;
}
#endif // HITLS_PKI_X509_VFY

#if defined(HITLS_PKI_X509_CRT_GEN) || defined(HITLS_PKI_X509_CRL_GEN) || defined(HITLS_PKI_X509_CSR_GEN)
#ifdef HITLS_CRYPTO_RSA
static int32_t X509_SetRsaPssDefaultParam(CRYPT_EAL_PkeyCtx *prvKey, int32_t mdId, HITLS_X509_Asn1AlgId *signAlgId)
{
    int32_t currentHash;
    CRYPT_MD_AlgId rsaMdId = (CRYPT_MD_AlgId)mdId;
    int32_t ret = CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_GET_RSA_MD, &currentHash, sizeof(int32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (currentHash == BSL_CID_UNKNOWN) {
        signAlgId->algId = BSL_CID_RSASSAPSS;
        signAlgId->rsaPssParam.mdId = rsaMdId;
        signAlgId->rsaPssParam.mgfId = rsaMdId;
        signAlgId->rsaPssParam.saltLen = 20; // 20: default saltLen
        BSL_Param param[4] = {
            {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &rsaMdId, sizeof(rsaMdId), 0},
            {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &rsaMdId, sizeof(rsaMdId), 0},
            {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &signAlgId->rsaPssParam.saltLen,
                sizeof(signAlgId->rsaPssParam.saltLen), 0},
            BSL_PARAM_END
        };
        return CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_SET_RSA_EMSA_PSS, param, 0);
    }

    if (currentHash != (int32_t)rsaMdId) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_MD_NOT_MATCH);
        return HITLS_X509_ERR_MD_NOT_MATCH;
    }
    int32_t currentMgfId;
    ret = CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_GET_RSA_MGF, &currentMgfId, sizeof(int32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    int32_t saltLen;
    ret = CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_GET_RSA_SALTLEN, &saltLen, sizeof(int32_t));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    signAlgId->algId = BSL_CID_RSASSAPSS;
    signAlgId->rsaPssParam.mdId = currentHash;
    signAlgId->rsaPssParam.mgfId = currentMgfId;
    signAlgId->rsaPssParam.saltLen = saltLen;
    return ret;
}

static int32_t X509_SetRsaPssParam(CRYPT_EAL_PkeyCtx *prvKey, int32_t mdId, const HITLS_X509_SignAlgParam *algParam,
    bool checkKeyParam, HITLS_X509_Asn1AlgId *signAlgId)
{
    if (algParam->rsaPss.mdId != (CRYPT_MD_AlgId)mdId) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_MD_NOT_MATCH);
        return HITLS_X509_ERR_MD_NOT_MATCH;
    }

    if (checkKeyParam) {
        int32_t ret = X509_CheckPssParam(prvKey, algParam->algId, &algParam->rsaPss);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
    }

    signAlgId->algId = BSL_CID_RSASSAPSS;
    signAlgId->rsaPssParam = algParam->rsaPss;
    BSL_Param param[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, (void *)&signAlgId->rsaPssParam.mdId,
            sizeof(algParam->rsaPss.mdId), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, (void *)&signAlgId->rsaPssParam.mgfId,
            sizeof(algParam->rsaPss.mgfId), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, (void *)&signAlgId->rsaPssParam.saltLen,
            sizeof(algParam->rsaPss.saltLen), 0},
        BSL_PARAM_END
    };
    return CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_SET_RSA_EMSA_PSS, param, 0);
}

static int32_t X509_SetRsaPkcsParam(CRYPT_EAL_PkeyCtx *prvKey, int32_t mdId, bool setPadding)
{
    if (setPadding) {
        int32_t pad = CRYPT_EMSA_PKCSV15;
        int32_t ret = CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_SET_RSA_PADDING, &pad, sizeof(pad));
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    }
    int32_t pkcs15Param = mdId;
    return CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcs15Param, sizeof(int32_t));
}

static int32_t X509_SetRsaSignParam(CRYPT_EAL_PkeyCtx *prvKey, int32_t mdId, const HITLS_X509_SignAlgParam *algParam,
    HITLS_X509_Asn1AlgId *signAlgId)
{
    int32_t pad;
    int32_t ret = CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_GET_RSA_PADDING, &pad, sizeof(pad));
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    switch (pad) {
        case CRYPT_EMSA_PSS:
            if (algParam != NULL) {
                return X509_SetRsaPssParam(prvKey, mdId, algParam, true, signAlgId);
            } else {
                return X509_SetRsaPssDefaultParam(prvKey, mdId, signAlgId);
            }
        case CRYPT_EMSA_PKCSV15:
            if (algParam != NULL) {
                BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_SIGN_PARAM);
                return HITLS_X509_ERR_SIGN_PARAM;
            }
            ret = X509_SetRsaPkcsParam(prvKey, mdId, false);
            break;
        default:
            if (algParam != NULL) {
                return X509_SetRsaPssParam(prvKey, mdId, algParam, false, signAlgId);
            } else {
                ret = X509_SetRsaPkcsParam(prvKey, mdId, true);
            }
            break;
    }
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    signAlgId->algId = BSL_OBJ_GetSignIdFromHashAndAsymId(BSL_CID_RSA, mdId);
    if (signAlgId->algId == BSL_CID_UNKNOWN) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_ENCODE_SIGNID);
        return HITLS_X509_ERR_ENCODE_SIGNID;
    }
    return HITLS_PKI_SUCCESS;
}
#endif // HITLS_CRYPTO_RSA

#ifdef HITLS_CRYPTO_SM2
static int32_t X509_SetSm2SignParam(CRYPT_EAL_PkeyCtx *prvKey, int32_t mdId, const HITLS_X509_SignAlgParam *algParam,
    HITLS_X509_Asn1AlgId *signAlgId)
{
    int32_t ret;
    if (mdId != BSL_CID_SM3) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_ENCODE_SIGNID);
        return HITLS_X509_ERR_ENCODE_SIGNID;
    }
    signAlgId->algId = BSL_CID_SM2DSAWITHSM3;
    if (algParam != NULL && algParam->sm2UserId.data != NULL && algParam->sm2UserId.dataLen != 0) {
        ret = CRYPT_EAL_PkeyCtrl(prvKey, CRYPT_CTRL_SET_SM2_USER_ID, algParam->sm2UserId.data,
            algParam->sm2UserId.dataLen);
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        signAlgId->sm2UserId.data = BSL_SAL_Dump(algParam->sm2UserId.data, algParam->sm2UserId.dataLen);
        if (signAlgId->sm2UserId.data == NULL) {
            BSL_ERR_PUSH_ERROR(BSL_DUMP_FAIL);
            return BSL_DUMP_FAIL;
        }
        signAlgId->sm2UserId.dataLen = algParam->sm2UserId.dataLen;
    }

    return HITLS_PKI_SUCCESS;
}
#endif // HITLS_CRYPTO_SM2

#if defined(HITLS_CRYPTO_RSA) || defined(HITLS_CRYPTO_SM2) || defined(HITLS_CRYPTO_MLDSA) || \
    defined(HITLS_CRYPTO_SLH_DSA) || defined(HITLS_CRYPTO_COMPOSITE_SIGN)
int32_t X509_PrepareSignKey(const CRYPT_EAL_PkeyCtx *prvKey, CRYPT_EAL_PkeyCtx **signKey, int32_t mdId,
    const HITLS_X509_SignAlgParam *algParam, HITLS_X509_Asn1AlgId *signAlgId, bool *freeSignKey,
    X509_SetSignParamCb setSignParam)
{
    CRYPT_EAL_PkeyCtx *key = CRYPT_EAL_PkeyDupCtx(prvKey);
    if (key == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_VFY_DUP_PUBKEY);
        return HITLS_X509_ERR_VFY_DUP_PUBKEY;
    }

    int32_t ret = setSignParam(key, mdId, algParam, signAlgId);
    if (ret != HITLS_PKI_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(key);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *freeSignKey = true;
    *signKey = key;
    return HITLS_PKI_SUCCESS;
}
#endif

static inline bool X509_IsValidHashAlg(CRYPT_MD_AlgId id)
{
    return id == CRYPT_MD_MD5 || id == CRYPT_MD_SHA1 || id == CRYPT_MD_SHA224 || id == CRYPT_MD_SHA256 ||
        id == CRYPT_MD_SHA384 || id == CRYPT_MD_SHA512 || id == CRYPT_MD_SM3;
}

static int32_t X509_CheckSignMdId(const CRYPT_EAL_PkeyCtx *prvKey, CRYPT_PKEY_AlgId keyAlgId, int32_t mdId,
    BslCid *slhProfileId)
{
#ifdef HITLS_CRYPTO_SLH_DSA
    if (keyAlgId == CRYPT_PKEY_SLH_DSA) {
        int32_t ret = CRYPT_EAL_PkeyCtrl((CRYPT_EAL_PkeyCtx *)(uintptr_t)prvKey, CRYPT_CTRL_GET_PARAID, slhProfileId,
            sizeof(*slhProfileId));
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        int32_t fixedMdId = BSL_CID_UNKNOWN;
        ret = OBJ_GetHashIdFromSignId((BslCid)*slhProfileId, &fixedMdId);
        if (ret != BSL_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        if (fixedMdId != BSL_CID_UNKNOWN && mdId != fixedMdId) {
            BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_MD_NOT_MATCH);
            return HITLS_X509_ERR_MD_NOT_MATCH;
        }
        return HITLS_PKI_SUCCESS;
    }
#else
    (void)prvKey;
    (void)keyAlgId;
    (void)slhProfileId;
#endif
    if (!X509_IsValidHashAlg(mdId)) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_HASHID);
        return HITLS_X509_ERR_HASHID;
    }
    return HITLS_PKI_SUCCESS;
}

#if defined(HITLS_CRYPTO_MLDSA) || defined(HITLS_CRYPTO_SLH_DSA) || defined(HITLS_CRYPTO_COMPOSITE_SIGN)
static int32_t X509_SetPqcSignParam(CRYPT_EAL_PkeyCtx *signKey, int32_t mdId,
    const HITLS_X509_SignAlgParam *algParam, HITLS_X509_Asn1AlgId *signAlgId)
{
    (void)mdId;
    (void)algParam;
    CRYPT_PKEY_AlgId keyAlgId = CRYPT_EAL_PkeyGetId(signKey);
#if defined(HITLS_CRYPTO_MLDSA) || defined(HITLS_CRYPTO_COMPOSITE_SIGN)
    if (keyAlgId == CRYPT_PKEY_ML_DSA || keyAlgId == CRYPT_PKEY_COMPOSITE) {
        int32_t ret = CRYPT_EAL_PkeyCtrl(signKey, CRYPT_CTRL_GET_PARAID, &signAlgId->algId,
            sizeof(signAlgId->algId));
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
#ifdef HITLS_CRYPTO_COMPOSITE_SIGN
        if (keyAlgId == CRYPT_PKEY_COMPOSITE &&
            (signAlgId->algId < BSL_CID_MLDSA44_RSA2048_PSS_SHA256 ||
            signAlgId->algId > BSL_CID_MLDSA87_ECDSA_P521_SHA512)) {
            return HITLS_X509_ERR_CERT_SIGN_ALG;
        }
#endif
    }
#endif
    return X509_NormalizePqcOperationState(signKey, keyAlgId, signAlgId->algId);
}
#endif

int32_t HITLS_X509_Sign(int32_t mdId, const CRYPT_EAL_PkeyCtx *prvKey, const HITLS_X509_SignAlgParam *algParam,
    void *obj, HITLS_X509_SignCb signCb)
{
#if !defined(HITLS_CRYPTO_RSA) && !defined(HITLS_CRYPTO_SM2)
    (void)algParam;
#endif
    CRYPT_PKEY_AlgId keyAlgId = CRYPT_EAL_PkeyGetId(prvKey);
    if (keyAlgId == CRYPT_PKEY_MAX) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_CERT_SIGN_ALG);
        return HITLS_X509_ERR_CERT_SIGN_ALG;
    }
    int32_t ret;
    CRYPT_EAL_PkeyCtx *signKey = (CRYPT_EAL_PkeyCtx *)(uintptr_t)prvKey;
    bool freeSignKey = false;
    HITLS_X509_Asn1AlgId signAlgId = {0};
    ret = X509_CheckSignMdId(prvKey, keyAlgId, mdId, &signAlgId.algId);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    switch (keyAlgId) {
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PKEY_RSA:
            ret = X509_PrepareSignKey(prvKey, &signKey, mdId, algParam, &signAlgId, &freeSignKey, X509_SetRsaSignParam);
            if (ret != HITLS_PKI_SUCCESS) {
                return ret;
            }
            break;
#endif
#if defined(HITLS_CRYPTO_ECDSA) || defined(HITLS_CRYPTO_ED25519)
        case CRYPT_PKEY_ECDSA:
        case CRYPT_PKEY_ED25519:
            signAlgId.algId = BSL_OBJ_GetSignIdFromHashAndAsymId((BslCid)keyAlgId, (BslCid)mdId);
            if (signAlgId.algId == BSL_CID_UNKNOWN) {
                BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_ENCODE_SIGNID);
                return HITLS_X509_ERR_ENCODE_SIGNID;
            }
            break;
#endif
#ifdef HITLS_CRYPTO_SM2
        case CRYPT_PKEY_SM2:
            ret = X509_PrepareSignKey(prvKey, &signKey, mdId, algParam, &signAlgId, &freeSignKey, X509_SetSm2SignParam);
            if (ret != HITLS_PKI_SUCCESS) {
                return ret;
            }
            break;
#endif
#ifdef HITLS_CRYPTO_MLDSA
        case CRYPT_PKEY_ML_DSA:
#endif
#ifdef HITLS_CRYPTO_SLH_DSA
        case CRYPT_PKEY_SLH_DSA:
#endif
#ifdef HITLS_CRYPTO_COMPOSITE_SIGN
        case CRYPT_PKEY_COMPOSITE:
#endif
#if defined(HITLS_CRYPTO_MLDSA) || defined(HITLS_CRYPTO_SLH_DSA) || defined(HITLS_CRYPTO_COMPOSITE_SIGN)
            ret = X509_PrepareSignKey(prvKey, &signKey, mdId, algParam, &signAlgId, &freeSignKey, X509_SetPqcSignParam);
            if (ret != HITLS_PKI_SUCCESS) {
                return ret;
            }
            break;
#endif
#ifdef HITLS_CRYPTO_XMSS
        case CRYPT_PKEY_XMSS:
            signAlgId.algId = (uint32_t)CRYPT_PKEY_XMSS;
            break;
#endif
#ifdef HITLS_CRYPTO_XMSSMT
        case CRYPT_PKEY_XMSSMT:
            signAlgId.algId = (uint32_t)CRYPT_PKEY_XMSSMT;
            break;
#endif
#ifdef HITLS_CRYPTO_HSS_LMS
        case CRYPT_PKEY_HSS_LMS:
            signAlgId.algId = BSL_CID_HSS_LMS;
            break;
#endif
        default:
            BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_CERT_SIGN_ALG);
            return HITLS_X509_ERR_CERT_SIGN_ALG;
    }

    ret = signCb(mdId, signKey, &signAlgId, obj);
    if (freeSignKey) {
        CRYPT_EAL_PkeyFreeCtx(signKey);
    }
    return ret;
}
#endif // HITLS_PKI_X509_CRT_GEN || HITLS_PKI_X509_CRL_GEN || HITLS_PKI_X509_CSR_GEN

uint32_t HITLS_X509_GetHashAlgSecBits(int32_t mdId)
{
    switch (mdId) {
        case CRYPT_MD_MD5:
            return 39;
        case CRYPT_MD_SHA1:
            return 63;
        case CRYPT_MD_SHA224:
        case CRYPT_MD_SHA3_224:
            return 112;
        case CRYPT_MD_SHA256:
        case CRYPT_MD_SM3:
        case CRYPT_MD_SHA3_256:
        case CRYPT_MD_SHAKE128:
            return 128;
        case CRYPT_MD_SHA384:
        case CRYPT_MD_SHA3_384:
            return 192;
        case CRYPT_MD_SHA512:
        case CRYPT_MD_SHA3_512:
        case CRYPT_MD_SHAKE256:
            return 256;
        default:
            return 0;
    }
}

#endif // HITLS_PKI_X509
