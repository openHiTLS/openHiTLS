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

#include <stdint.h>
#include <string.h>

#ifdef HITLS_BSL_SAL_FILE
#include "sal_file.h"
#endif
#include "bsl_types.h"
#include "bsl_asn1_internal.h"
#include "bsl_sal.h"

#ifdef HITLS_BSL_PEM
#include "bsl_pem_internal.h"
#endif // HITLS_BSL_PEM

#include "bsl_err_internal.h"
#include "crypt_errno.h"
#include "crypt_types.h"
#include "crypt_params_key.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_codecs.h"
#include "crypt_codecskey_local.h"
#include "crypt_codecskey.h"

int32_t CRYPT_EAL_GetEncodeFormat(const char *format)
{
    if (format == NULL) {
        return BSL_FORMAT_UNKNOWN;
    }
    static const struct {
        const char *formatStr;
        int32_t formatInt;
    } FORMAT_MAP[] = {
        {"ASN1", BSL_FORMAT_ASN1},
        {"PEM", BSL_FORMAT_PEM},
        {"PFX_COM", BSL_FORMAT_PFX_COM},
        {"PKCS12", BSL_FORMAT_PKCS12},
        {"OBJECT", BSL_FORMAT_OBJECT}
    };

    for (size_t i = 0; i < sizeof(FORMAT_MAP) / sizeof(FORMAT_MAP[0]); i++) {
        if (strcmp(format, FORMAT_MAP[i].formatStr) == 0) {
            return FORMAT_MAP[i].formatInt;
        }
    }

    return BSL_FORMAT_UNKNOWN;
}

#ifdef HITLS_BSL_PEM

typedef int32_t (*PemSymbolGet)(int32_t type, BSL_PEM_Symbol *symbol);

static int32_t EAL_TryGetPemPubKeySymbol(int32_t type, BSL_PEM_Symbol *symbol)
{
    switch (type) {
        case CRYPT_PUBKEY_SUBKEY:
            symbol->head = BSL_PEM_PUB_KEY_BEGIN_STR;
            symbol->tail = BSL_PEM_PUB_KEY_END_STR;
            return CRYPT_SUCCESS;
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PUBKEY_RSA:
            symbol->head = BSL_PEM_RSA_PUB_KEY_BEGIN_STR;
            symbol->tail = BSL_PEM_RSA_PUB_KEY_END_STR;
            return CRYPT_SUCCESS;
#endif
        default:
            return CRYPT_DECODE_NO_SUPPORT_TYPE;
    }
}

static int32_t EAL_GetPemPubKeySymbol(int32_t type, BSL_PEM_Symbol *symbol)
{
    int32_t ret = EAL_TryGetPemPubKeySymbol(type, symbol);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
    }
    return ret;
}

static int32_t EAL_TryGetPemPriKeySymbol(int32_t type, BSL_PEM_Symbol *symbol)
{
    switch (type) {
#ifdef HITLS_CRYPTO_ECDSA
        case CRYPT_PRIKEY_ECC:
            symbol->head = BSL_PEM_EC_PRI_KEY_BEGIN_STR;
            symbol->tail = BSL_PEM_EC_PRI_KEY_END_STR;
            return CRYPT_SUCCESS;
#endif
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PRIKEY_RSA:
            symbol->head = BSL_PEM_RSA_PRI_KEY_BEGIN_STR;
            symbol->tail = BSL_PEM_RSA_PRI_KEY_END_STR;
            return CRYPT_SUCCESS;
#endif
#ifdef HITLS_CRYPTO_DSA
        case CRYPT_PRIKEY_DSA:
            symbol->head = BSL_PEM_DSA_PRI_KEY_BEGIN_STR;
            symbol->tail = BSL_PEM_DSA_PRI_KEY_END_STR;
            return CRYPT_SUCCESS;
#endif
        case CRYPT_PRIKEY_PKCS8_UNENCRYPT:
            symbol->head = BSL_PEM_PRI_KEY_BEGIN_STR;
            symbol->tail = BSL_PEM_PRI_KEY_END_STR;
            return CRYPT_SUCCESS;
        case CRYPT_PRIKEY_PKCS8_ENCRYPT:
            symbol->head = BSL_PEM_P8_PRI_KEY_BEGIN_STR;
            symbol->tail = BSL_PEM_P8_PRI_KEY_END_STR;
            return CRYPT_SUCCESS;
        default:
            return CRYPT_DECODE_NO_SUPPORT_TYPE;
    }
}

static int32_t EAL_GetPemPriKeySymbol(int32_t type, BSL_PEM_Symbol *symbol)
{
    int32_t ret = EAL_TryGetPemPriKeySymbol(type, symbol);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
    }
    return ret;
}
#endif // HITLS_BSL_PEM

#ifdef HITLS_CRYPTO_KEY_DECODE
int32_t CRYPT_EAL_ParseAsn1PriKey(CRYPT_EAL_LibCtx *libctx, const char *attrName, int32_t type, BSL_Buffer *encode,
    const BSL_Buffer *pwd, CRYPT_EAL_PkeyCtx **ealPriKey)
{
    (void)pwd;
    switch (type) {
#ifdef HITLS_CRYPTO_ECDSA
        case CRYPT_PRIKEY_ECC:
            return ParseEccPrikeyAsn1Buff(libctx, attrName, encode->data, encode->dataLen, NULL, ealPriKey);
#endif
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PRIKEY_RSA:
            return ParseRsaPrikeyAsn1Buff(libctx, attrName, encode->data, encode->dataLen, NULL, BSL_CID_UNKNOWN,
                ealPriKey);
#endif
#ifdef HITLS_CRYPTO_DSA
        case CRYPT_PRIKEY_DSA:
            return ParseDsaPrikeyAsn1Buff(libctx, attrName, encode->data, encode->dataLen, ealPriKey);
#endif
        case CRYPT_PRIKEY_PKCS8_UNENCRYPT:
            return ParsePk8PriKeyBuff(libctx, attrName, encode, ealPriKey);
#ifdef HITLS_CRYPTO_KEY_EPKI
        case CRYPT_PRIKEY_PKCS8_ENCRYPT:
            return ParsePk8EncPriKeyBuff(libctx, attrName, encode, pwd, ealPriKey);
#endif
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_DECODE_NO_SUPPORT_TYPE);
            return CRYPT_DECODE_NO_SUPPORT_TYPE;
    }
}

int32_t CRYPT_EAL_ParseAsn1PubKey(CRYPT_EAL_LibCtx *libctx, const char *attrName, int32_t type, BSL_Buffer *encode,
                                  CRYPT_EAL_PkeyCtx **ealPubKey)
{
    switch (type) {
        case CRYPT_PUBKEY_SUBKEY_WITHOUT_SEQ:
            return CRYPT_EAL_ParseAsn1SubPubkey(libctx, attrName, encode->data, encode->dataLen, (void **)ealPubKey,
                false);
        case CRYPT_PUBKEY_SUBKEY:
            return CRYPT_EAL_ParseAsn1SubPubkey(libctx, attrName, encode->data, encode->dataLen, (void **)ealPubKey,
                true);
        default:
#ifdef HITLS_CRYPTO_RSA
            return ParseRsaPubkeyAsn1Buff(libctx, attrName, encode->data, encode->dataLen, NULL, ealPubKey,
                BSL_CID_UNKNOWN);
#else
            BSL_ERR_PUSH_ERROR(CRYPT_DECODE_NO_SUPPORT_TYPE);
            return CRYPT_DECODE_NO_SUPPORT_TYPE;
#endif
    }
}

typedef struct {
    int32_t (*parse)(CRYPT_EAL_LibCtx *, const char *, int32_t, BSL_Buffer *, const BSL_Buffer *, CRYPT_EAL_PkeyCtx **);
#ifdef HITLS_BSL_PEM
    PemSymbolGet pemSymbol;
    bool isPrivate;
#endif
} KeyDecodeMethod;

static int32_t ParsePublicKeyAsn1(CRYPT_EAL_LibCtx *libctx, const char *attrName, int32_t type, BSL_Buffer *encode,
                                  const BSL_Buffer *pwd, CRYPT_EAL_PkeyCtx **key)
{
    (void)pwd;
    return CRYPT_EAL_ParseAsn1PubKey(libctx, attrName, type, encode, key);
}

static const KeyDecodeMethod g_prvDecode = {
    CRYPT_EAL_ParseAsn1PriKey,
#ifdef HITLS_BSL_PEM
    EAL_GetPemPriKeySymbol,
    true,
#endif
};

static const KeyDecodeMethod g_pubDecode = {
    ParsePublicKeyAsn1,
#ifdef HITLS_BSL_PEM
    EAL_GetPemPubKeySymbol,
    false,
#endif
};

#ifdef HITLS_BSL_PEM
static int32_t ParseKeyPem(CRYPT_EAL_LibCtx *libctx, const char *attrName, int32_t type, BSL_Buffer *encode,
                           const BSL_Buffer *pwd, CRYPT_EAL_PkeyCtx **key, const KeyDecodeMethod *method)
{
    BSL_PEM_Symbol symbol;
    int32_t ret = method->pemSymbol(type, &symbol);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    char *buff = (char *)encode->data;
    uint32_t buffLen = encode->dataLen;
    BSL_Buffer asn1 = {0};
#ifdef HITLS_BSL_PEM_ENCRYPTED
    if (!method->isPrivate) {
        ret = BSL_PEM_DecodePemToAsn1(&buff, &buffLen, &symbol, &asn1.data, &asn1.dataLen);
    } else {
        uint8_t *pwdData = pwd != NULL ? pwd->data : NULL;
        uint32_t pwdLen = pwd != NULL ? pwd->dataLen : 0;
        ret = BSL_PEM_DecodeEncryptedPemToAsn1(&buff, &buffLen, &symbol, &asn1.data, &asn1.dataLen, pwdData, pwdLen,
            CRYPT_EAL_ParseEncryptedPem);
    }
#else
    ret = BSL_PEM_DecodePemToAsn1(&buff, &buffLen, &symbol, &asn1.data, &asn1.dataLen);
#endif
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    ret = method->parse(libctx, attrName, type, &asn1, pwd, key);
    BSL_SAL_ClearFree(asn1.data, asn1.dataLen);
    return ret;
}
#endif

static int32_t ParseKeyBuff(CRYPT_EAL_LibCtx *libctx, const char *attrName, BSL_ParseFormat format, int32_t type,
                            BSL_Buffer *encode, const BSL_Buffer *pwd, CRYPT_EAL_PkeyCtx **key,
                            const KeyDecodeMethod *method)
{
    if (encode == NULL || encode->data == NULL || encode->dataLen == 0 || key == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
#ifdef HITLS_BSL_PEM
    if (format == BSL_FORMAT_UNKNOWN) {
        format = BSL_PEM_IsPemFormat((char *)encode->data, encode->dataLen) ? BSL_FORMAT_PEM : BSL_FORMAT_ASN1;
    }
    if (format == BSL_FORMAT_PEM) {
        return ParseKeyPem(libctx, attrName, type, encode, pwd, key, method);
    }
#endif
    if (format == BSL_FORMAT_ASN1) {
        return method->parse(libctx, attrName, type, encode, pwd, key);
    }
    return CRYPT_DECODE_NO_SUPPORT_FORMAT;
}

int32_t CRYPT_EAL_PriKeyParseBuff(CRYPT_EAL_LibCtx *libctx, const char *attrName, BSL_ParseFormat format, int32_t type,
                                  BSL_Buffer *encode, const BSL_Buffer *pwd, CRYPT_EAL_PkeyCtx **key)
{
    return ParseKeyBuff(libctx, attrName, format, type, encode, pwd, key, &g_prvDecode);
}

int32_t CRYPT_EAL_PubKeyParseBuff(CRYPT_EAL_LibCtx *libctx, const char *attrName, BSL_ParseFormat format, int32_t type,
                                  BSL_Buffer *encode, CRYPT_EAL_PkeyCtx **key)
{
    return ParseKeyBuff(libctx, attrName, format, type, encode, NULL, key, &g_pubDecode);
}

typedef struct {
    uint64_t entryId;
    bool valid;
} CodecsKeyErrSnapshot;

static void CodecsKeyErrSave(CodecsKeyErrSnapshot *snap)
{
    snap->entryId = 0;
    snap->valid = false;
#ifdef HITLS_BSL_ERR
    int32_t err = BSL_ERR_PeekLastErrorWithId(&snap->entryId);
    snap->valid = (err == BSL_SUCCESS || snap->entryId != 0u);
#endif
}

static void CodecsKeyErrRestore(const CodecsKeyErrSnapshot *snap)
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

#ifdef HITLS_BSL_PEM
static bool CodecsKeyPemHasHeader(const BSL_Buffer *encode, const char *head)
{
    if (encode == NULL || encode->data == NULL || head == NULL) {
        return false;
    }
    size_t headLen = strlen(head);
    if (headLen == 0 || encode->dataLen < headLen) {
        return false;
    }
    for (uint32_t i = 0; i + headLen <= encode->dataLen; i++) {
        if (memcmp(encode->data + i, head, headLen) == 0) {
            return true;
        }
    }
    return false;
}
#endif

int32_t CRYPT_EAL_UnKnownKeyParseBuff(CRYPT_EAL_LibCtx *libctx, const char *attrName, BSL_ParseFormat format,
    const BSL_Buffer *pwd, BSL_Buffer *encode, CRYPT_EAL_PkeyCtx **ealPKey)
{
    int32_t ret;
    CodecsKeyErrSnapshot errSnap;
    CodecsKeyErrSave(&errSnap);
#ifdef HITLS_BSL_ERR
    bool suppressed = BSL_ERR_PushSuppressBegin();
#endif
#ifdef HITLS_BSL_PEM
    bool isPem = (format == BSL_FORMAT_PEM) ||
        (format == BSL_FORMAT_UNKNOWN && encode != NULL && encode->data != NULL && encode->dataLen > 0 &&
         BSL_PEM_IsPemFormat((char *)encode->data, encode->dataLen));
#endif
    for (int32_t type = CRYPT_PRIKEY_PKCS8_UNENCRYPT; type <= CRYPT_PRIKEY_DSA; type++) {
#ifdef HITLS_BSL_PEM
        if (isPem) {
            BSL_PEM_Symbol sym = {0};
            if (EAL_TryGetPemPriKeySymbol(type, &sym) != CRYPT_SUCCESS || !CodecsKeyPemHasHeader(encode, sym.head)) {
                continue;
            }
        }
#endif
        ret = CRYPT_EAL_PriKeyParseBuff(libctx, attrName, format, type, encode, pwd, ealPKey);
        if (ret == CRYPT_SUCCESS) {
#ifdef HITLS_BSL_ERR
            BSL_ERR_PushSuppressEnd(suppressed);
#endif
            CodecsKeyErrRestore(&errSnap);
            return ret;
        }
        CodecsKeyErrRestore(&errSnap);
    }

    for (int32_t type = CRYPT_PUBKEY_SUBKEY; type <= CRYPT_PUBKEY_SUBKEY_WITHOUT_SEQ; type++) {
#ifdef HITLS_BSL_PEM
        if (isPem) {
            BSL_PEM_Symbol sym = {0};
            if (EAL_TryGetPemPubKeySymbol(type, &sym) != CRYPT_SUCCESS || !CodecsKeyPemHasHeader(encode, sym.head)) {
                continue;
            }
        }
#endif
        ret = CRYPT_EAL_PubKeyParseBuff(libctx, attrName, format, type, encode, ealPKey);
        if (ret == CRYPT_SUCCESS) {
#ifdef HITLS_BSL_ERR
            BSL_ERR_PushSuppressEnd(suppressed);
#endif
            CodecsKeyErrRestore(&errSnap);
            return ret;
        }
        CodecsKeyErrRestore(&errSnap);
    }

#ifdef HITLS_BSL_ERR
    BSL_ERR_PushSuppressEnd(suppressed);
#endif
    BSL_ERR_PUSH_ERROR(CRYPT_DECODE_NO_SUPPORT_TYPE);
    return CRYPT_DECODE_NO_SUPPORT_TYPE;
}

#ifdef HITLS_CRYPTO_KEY_DECODE_CHAIN
static int32_t SetDecodePoolParamForKey(CRYPT_DECODER_PoolCtx *poolCtx, char *targetType, char *targetFormat)
{
    int32_t ret = CRYPT_DECODE_PoolCtrl(poolCtx, CRYPT_DECODE_POOL_CMD_SET_TARGET_FORMAT, targetFormat,
        (int32_t)strlen(targetFormat));
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    return CRYPT_DECODE_PoolCtrl(poolCtx, CRYPT_DECODE_POOL_CMD_SET_TARGET_TYPE, targetType,
        (int32_t)strlen(targetType));
}

static int32_t GetObjectFromOutData(BSL_Param *outData, void **object)
{
    if (outData == NULL || object == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    BSL_Param *param = BSL_PARAM_FindParam(outData, CRYPT_PARAM_DECODE_OBJECT_DATA);
    if (param == NULL || param->valueType != BSL_PARAM_TYPE_CTX_PTR || param->value == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    *object = param->value;
    return CRYPT_SUCCESS;
}

int32_t ProviderDecodeBuffKeyEx(CRYPT_EAL_LibCtx *libCtx, const char *attrName, int32_t pkeyAlgId, const char *format,
    const char *type, BSL_Buffer *encode, const BSL_Buffer *pwd, CRYPT_EAL_PkeyCtx **ealPKey)
{
    char *targetType = "HIGH_KEY";
    char *targetFormat = "OBJECT";
    uint32_t index = 0;
    int32_t algId;
    BSL_Param *outParam = NULL;
    /**
     * isFreeOutData controls ownership transfer:
     * - Initialized to false, meaning poolCtx owns decoded objects by default
     * - On success: SET_FLAG_FREE_OUT_DATA(false) tells poolCtx to NOT free tmpPKey,
     *   transferring ownership to caller via *ealPKey = tmpPKey
     * - On failure: poolCtx retains ownership, CRYPT_DECODE_PoolFreeCtx() cleans up all resources
     */
    bool isFreeOutData = false;
    BSL_Param input[3] = {{0}, {0}, BSL_PARAM_END};
    CRYPT_EAL_PkeyCtx *tmpPKey = NULL;
    if (encode == NULL || encode->data == NULL || encode->dataLen == 0 || ealPKey == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    CRYPT_DECODER_PoolCtx *poolCtx = CRYPT_DECODE_PoolNewCtx(libCtx, attrName, pkeyAlgId, format, type);
    if (poolCtx == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = SetDecodePoolParamForKey(poolCtx, targetType, targetFormat);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }
    (void)BSL_PARAM_InitValue(&input[index++], CRYPT_PARAM_DECODE_BUFFER_DATA, BSL_PARAM_TYPE_OCTETS, encode->data,
        encode->dataLen);
    if (pwd != NULL) {
        (void)BSL_PARAM_InitValue(&input[index++], CRYPT_PARAM_DECODE_PASSWORD, BSL_PARAM_TYPE_OCTETS, pwd->data,
            pwd->dataLen);
    }
    ret = CRYPT_DECODE_PoolDecode(poolCtx, input, &outParam);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }
    ret = GetObjectFromOutData(outParam, (void **)(&tmpPKey));
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }
    algId = CRYPT_EAL_PkeyGetId(tmpPKey);
    if (pkeyAlgId != BSL_CID_UNKNOWN && algId != pkeyAlgId) {
        ret = CRYPT_EAL_ERR_ALGID;
        BSL_ERR_PUSH_ERROR(CRYPT_EAL_ERR_ALGID);
        goto EXIT;
    }
    ret = CRYPT_DECODE_PoolCtrl(poolCtx, CRYPT_DECODE_POOL_CMD_SET_FLAG_FREE_OUT_DATA, &isFreeOutData, sizeof(bool));
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }
    *ealPKey = tmpPKey;
    BSL_SAL_Free(outParam);
EXIT:
    CRYPT_DECODE_PoolFreeCtx(poolCtx);
    return ret;
}
#endif /* HITLS_CRYPTO_KEY_DECODE_CHAIN */

int32_t ProviderDecodeBuffKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, int32_t format, int32_t type,
    BSL_Buffer *encode, const BSL_Buffer *pwd, CRYPT_EAL_PkeyCtx **ealPKey)
{
    switch (type) {
        case CRYPT_PRIKEY_PKCS8_UNENCRYPT:
        case CRYPT_PRIKEY_PKCS8_ENCRYPT:
#ifdef HITLS_CRYPTO_ECDSA
        case CRYPT_PRIKEY_ECC:
#endif
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PRIKEY_RSA:
#endif
#ifdef HITLS_CRYPTO_DSA
        case CRYPT_PRIKEY_DSA:
#endif
            return CRYPT_EAL_PriKeyParseBuff(libCtx, attrName, format, type, encode, pwd, ealPKey);
        case CRYPT_PUBKEY_SUBKEY_WITHOUT_SEQ:
        case CRYPT_PUBKEY_SUBKEY:
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PUBKEY_RSA:
#endif
            return CRYPT_EAL_PubKeyParseBuff(libCtx, attrName, format, type, encode, ealPKey);
        case CRYPT_ENCDEC_UNKNOW:
            return CRYPT_EAL_UnKnownKeyParseBuff(libCtx, attrName, format, pwd, encode, ealPKey);
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_DECODE_NO_SUPPORT_TYPE);
            return CRYPT_DECODE_NO_SUPPORT_TYPE;
    }
}

int32_t CRYPT_EAL_ProviderDecodeBuffKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, int32_t pkeyAlgId,
    const char *format, const char *type, BSL_Buffer *encode, const BSL_Buffer *pwd, CRYPT_EAL_PkeyCtx **ealPKey)
{
#ifdef HITLS_CRYPTO_KEY_DECODE_CHAIN
    return ProviderDecodeBuffKeyEx(libCtx, attrName, pkeyAlgId, format, type, encode, pwd, ealPKey);
#else
    int32_t encodeType = CRYPT_EAL_GetEncodeType(type);
    int32_t encodeFormat = CRYPT_EAL_GetEncodeFormat(format);
    int32_t ret = ProviderDecodeBuffKey(libCtx, attrName, encodeFormat, encodeType, encode, pwd, ealPKey);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (pkeyAlgId != BSL_CID_UNKNOWN) {
        int32_t algId = CRYPT_EAL_PkeyGetId(*ealPKey);
        if (algId != pkeyAlgId) {
            CRYPT_EAL_PkeyFreeCtx(*ealPKey);
            *ealPKey = NULL;
            BSL_ERR_PUSH_ERROR(CRYPT_EAL_ERR_ALGID);
            return CRYPT_EAL_ERR_ALGID;
        }
    }
    return CRYPT_SUCCESS;
#endif
}

int32_t CRYPT_EAL_DecodeBuffKey(int32_t format, int32_t type, BSL_Buffer *encode, const uint8_t *pwd, uint32_t pwdlen,
    CRYPT_EAL_PkeyCtx **ealPKey)
{
    BSL_Buffer pwdBuffer = {(uint8_t *)(uintptr_t)pwd, pwdlen};
    return ProviderDecodeBuffKey(NULL, NULL, format, type, encode, &pwdBuffer, ealPKey);
}

#ifdef HITLS_BSL_SAL_FILE
int32_t CRYPT_EAL_DecodeFileKey(int32_t format, int32_t type, const char *path, uint8_t *pwd, uint32_t pwdlen,
    CRYPT_EAL_PkeyCtx **ealPKey)
{
    if (path == NULL || strlen(path) > PATH_MAX_LEN) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    uint8_t *data = NULL;
    uint32_t dataLen = 0;
    int32_t ret = BSL_SAL_ReadFile(path, &data, &dataLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    BSL_Buffer encode = {data, dataLen};
    ret = CRYPT_EAL_DecodeBuffKey(format, type, &encode, pwd, pwdlen, ealPKey);
    BSL_SAL_ClearFree(data, dataLen);
    return ret;
}

int32_t CRYPT_EAL_ProviderDecodeFileKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, int32_t pkeyAlgId,
    const char *format, const char *type, const char *path, const BSL_Buffer *pwd, CRYPT_EAL_PkeyCtx **ealPKey)
{
    if (path == NULL || strlen(path) > PATH_MAX_LEN) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    uint8_t *data = NULL;
    uint32_t dataLen = 0;
    int32_t ret = BSL_SAL_ReadFile(path, &data, &dataLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    BSL_Buffer encode = {data, dataLen};
    ret = CRYPT_EAL_ProviderDecodeBuffKey(libCtx, attrName, pkeyAlgId, format, type, &encode, pwd, ealPKey);
    BSL_SAL_ClearFree(data, dataLen);
    return ret;
}
#endif // HITLS_BSL_SAL_FILE

#endif // HITLS_CRYPTO_KEY_DECODE

int32_t CRYPT_EAL_GetEncodeType(const char *type)
{
    if (type == NULL) {
        return CRYPT_ENCDEC_UNKNOW;
    }
    static const struct {
        const char *typeStr;
        int32_t typeInt;
    } TYPE_MAP[] = {
        {"PRIKEY_PKCS8_UNENCRYPT", CRYPT_PRIKEY_PKCS8_UNENCRYPT},
        {"PRIKEY_PKCS8_ENCRYPT", CRYPT_PRIKEY_PKCS8_ENCRYPT}, {"PRIKEY_RSA", CRYPT_PRIKEY_RSA},
        {"PRIKEY_ECC", CRYPT_PRIKEY_ECC}, {"PRIKEY_DSA", CRYPT_PRIKEY_DSA},
        {"PUBKEY_SUBKEY", CRYPT_PUBKEY_SUBKEY}, {"PUBKEY_RSA", CRYPT_PUBKEY_RSA},
        {"PUBKEY_SUBKEY_WITHOUT_SEQ", CRYPT_PUBKEY_SUBKEY_WITHOUT_SEQ}
    };

    for (size_t i = 0; i < sizeof(TYPE_MAP) / sizeof(TYPE_MAP[0]); i++) {
        if (strcmp(type, TYPE_MAP[i].typeStr) == 0) {
            return TYPE_MAP[i].typeInt;
        }
    }

    return CRYPT_ENCDEC_UNKNOW;
}

#ifdef HITLS_CRYPTO_KEY_ENCODE

int32_t CRYPT_EAL_EncodeAsn1PriKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPriKey,
    const CRYPT_EncodeParam *encodeParam, const BSL_Param *param, int32_t type, BSL_Buffer *encode)
{
#ifndef HITLS_CRYPTO_KEY_EPKI
    (void)libCtx;
    (void)attrName;
    (void)encodeParam;
#endif
    switch (type) {
#if defined(HITLS_CRYPTO_ECDSA) || defined(HITLS_CRYPTO_SM2)
        case CRYPT_PRIKEY_ECC:
            return EncodeEccPrikeyAsn1Buff(ealPriKey, NULL, encode);
#endif
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PRIKEY_RSA:
            return EncodeRsaPrikeyAsn1Buff(ealPriKey, encode);
#endif
        case CRYPT_PRIKEY_PKCS8_UNENCRYPT:
            return EncodePk8PriKeyBuff(ealPriKey, param, encode);
#ifdef HITLS_CRYPTO_KEY_EPKI
        case CRYPT_PRIKEY_PKCS8_ENCRYPT:
            return EncodePk8EncPriKeyBuff(libCtx, attrName, ealPriKey, encodeParam, param, encode);
#endif
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_ENCODE_NO_SUPPORT_FORMAT);
            return CRYPT_ENCODE_NO_SUPPORT_FORMAT;
    }
}

#ifdef HITLS_BSL_PEM
static int32_t EncodeKeyPem(BSL_Buffer *asn1, int32_t type, PemSymbolGet getSymbol, BSL_Buffer *encode)
{
    BSL_PEM_Symbol symbol = {0};
    int32_t ret = getSymbol(type, &symbol);
    if (ret == CRYPT_SUCCESS) {
        ret = BSL_PEM_EncodeAsn1ToPem(asn1->data, asn1->dataLen, &symbol, (char **)&encode->data, &encode->dataLen);
        if (ret != BSL_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
        }
    }

    BSL_SAL_ClearFree(asn1->data, asn1->dataLen);
    return ret;
}

int32_t CRYPT_EAL_EncodePemPriKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPriKey,
    const CRYPT_EncodeParam *encodeParam, const BSL_Param *param, int32_t type, BSL_Buffer *encode)
{
    BSL_Buffer asn1 = {0};
    int32_t ret = CRYPT_EAL_EncodeAsn1PriKey(libCtx, attrName, ealPriKey, encodeParam, param, type, &asn1);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return EncodeKeyPem(&asn1, type, EAL_GetPemPriKeySymbol, encode);
}
#endif // HITLS_BSL_PEM

int32_t CRYPT_EAL_PriKeyEncodeBuff(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPriKey,
    const CRYPT_EncodeParam *encodeParam, const BSL_Param *param, BSL_ParseFormat format, int32_t type,
    BSL_Buffer *encode)
{
    if (ealPriKey == NULL || encode == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }

    switch (format) {
        case BSL_FORMAT_ASN1:
            return CRYPT_EAL_EncodeAsn1PriKey(libCtx, attrName, ealPriKey, encodeParam, param, type, encode);
#ifdef HITLS_BSL_PEM
        case BSL_FORMAT_PEM:
            return CRYPT_EAL_EncodePemPriKey(libCtx, attrName, ealPriKey, encodeParam, param, type, encode);
#endif // HITLS_BSL_PEM
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_ENCODE_NO_SUPPORT_FORMAT);
            return CRYPT_ENCODE_NO_SUPPORT_FORMAT;
    }
}

int32_t CRYPT_EAL_PubKeyEncodeBuff(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_ParseFormat format, int32_t type,
    BSL_Buffer *encode)
{
    return CRYPT_EAL_EncodePubKeyBuffInternal(ealPubKey, format, type, true, encode);
}

static int32_t ProviderEncodeBuffKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPKey,
    const CRYPT_EncodeParam *encodeParam, const BSL_Param *param, int32_t format, int32_t type, BSL_Buffer *encode)
{
    switch (type) {
        case CRYPT_PRIKEY_PKCS8_UNENCRYPT:
        case CRYPT_PRIKEY_PKCS8_ENCRYPT:
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PRIKEY_RSA:
#endif
#ifdef HITLS_CRYPTO_ECDSA
        case CRYPT_PRIKEY_ECC:
#endif
            return CRYPT_EAL_PriKeyEncodeBuff(libCtx, attrName, ealPKey, encodeParam, param, format, type, encode);
        case CRYPT_PUBKEY_SUBKEY:
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PUBKEY_RSA:
#endif
            return CRYPT_EAL_PubKeyEncodeBuff(ealPKey, format, type, encode);
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_ENCODE_NO_SUPPORT_TYPE);
            return CRYPT_ENCODE_NO_SUPPORT_TYPE;
    }
}

int32_t CRYPT_EAL_ProviderEncodeBuffKeyEx(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPKey,
    const BSL_Param *param, const char *format, const char *type, BSL_Buffer *encode)
{
    int32_t encodeType = CRYPT_EAL_GetEncodeType(type);
    int32_t encodeFormat = CRYPT_EAL_GetEncodeFormat(format);
    return ProviderEncodeBuffKey(libCtx, attrName, ealPKey, NULL, param, encodeFormat, encodeType, encode);
}

int32_t CRYPT_EAL_ProviderEncodeBuffKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPKey,
    const CRYPT_EncodeParam *encodeParam, const char *format, const char *type, BSL_Buffer *encode)
{
    int32_t encodeType = CRYPT_EAL_GetEncodeType(type);
    int32_t encodeFormat = CRYPT_EAL_GetEncodeFormat(format);
    return ProviderEncodeBuffKey(libCtx, attrName, ealPKey, encodeParam, NULL, encodeFormat, encodeType, encode);
}

int32_t CRYPT_EAL_EncodeBuffKeyEx(CRYPT_EAL_PkeyCtx *ealPKey, const BSL_Param *param, int32_t format, int32_t type,
    BSL_Buffer *encode)
{
    return ProviderEncodeBuffKey(NULL, NULL, ealPKey, NULL, param, format, type, encode);
}

int32_t CRYPT_EAL_EncodeBuffKey(CRYPT_EAL_PkeyCtx *ealPKey, const CRYPT_EncodeParam *encodeParam, int32_t format,
    int32_t type, BSL_Buffer *encode)
{
    return ProviderEncodeBuffKey(NULL, NULL, ealPKey, encodeParam, NULL, format, type, encode);
}

static int32_t CRYPT_EAL_EncodeAsn1PubKey(CRYPT_EAL_PkeyCtx *ealPubKey, int32_t type, bool isComplete,
    BSL_Buffer *encode)
{
    switch (type) {
        case CRYPT_PUBKEY_SUBKEY:
            return CRYPT_EAL_EncodeAsn1SubPubkey(ealPubKey, isComplete, encode);
#ifdef HITLS_CRYPTO_RSA
        case CRYPT_PUBKEY_RSA:
            return EncodeRsaPubkeyAsn1Buff(ealPubKey, NULL, encode);
#endif
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_ENCODE_NO_SUPPORT_TYPE);
            return CRYPT_ENCODE_NO_SUPPORT_TYPE;
    }
}

int32_t CRYPT_EAL_EncodePubKeyBuffInternal(CRYPT_EAL_PkeyCtx *ealPubKey, BSL_ParseFormat format, int32_t type,
                                           bool isComplete, BSL_Buffer *encode)
{
    if (ealPubKey == NULL || encode == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    if (format != BSL_FORMAT_ASN1
#ifdef HITLS_BSL_PEM
        && format != BSL_FORMAT_PEM
#endif
    ) {
        BSL_ERR_PUSH_ERROR(CRYPT_ENCODE_NO_SUPPORT_FORMAT);
        return CRYPT_ENCODE_NO_SUPPORT_FORMAT;
    }
#ifdef HITLS_BSL_PEM
    BSL_Buffer asn1 = {0};
    int32_t ret = CRYPT_EAL_EncodeAsn1PubKey(ealPubKey, type, isComplete, format == BSL_FORMAT_PEM ? &asn1 : encode);
    if (format == BSL_FORMAT_ASN1) {
        return ret;
    }
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return EncodeKeyPem(&asn1, type, EAL_GetPemPubKeySymbol, encode);
#else
    return CRYPT_EAL_EncodeAsn1PubKey(ealPubKey, type, isComplete, encode);
#endif
}

#ifdef HITLS_BSL_SAL_FILE
static int32_t ProviderEncodeFileKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPKey,
    const CRYPT_EncodeParam *encodeParam, const BSL_Param *param, int32_t format, int32_t type, const char *path)
{
    if (path == NULL || strlen(path) > PATH_MAX_LEN) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    BSL_Buffer encode = {0};
    int32_t ret = ProviderEncodeBuffKey(libCtx, attrName, ealPKey, encodeParam, param, format, type, &encode);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    ret = BSL_SAL_WriteFile(path, encode.data, encode.dataLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
    }
    BSL_SAL_Free(encode.data);
    return ret;
}

int32_t CRYPT_EAL_ProviderEncodeFileKeyEx(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPKey,
    const BSL_Param *param, const char *format, const char *type, const char *path)
{
    int32_t encodeType = CRYPT_EAL_GetEncodeType(type);
    int32_t encodeFormat = CRYPT_EAL_GetEncodeFormat(format);
    return ProviderEncodeFileKey(libCtx, attrName, ealPKey, NULL, param, encodeFormat, encodeType, path);
}

int32_t CRYPT_EAL_ProviderEncodeFileKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPKey,
    const CRYPT_EncodeParam *encodeParam, const char *format, const char *type, const char *path)
{
    int32_t encodeType = CRYPT_EAL_GetEncodeType(type);
    int32_t encodeFormat = CRYPT_EAL_GetEncodeFormat(format);
    return ProviderEncodeFileKey(libCtx, attrName, ealPKey, encodeParam, NULL, encodeFormat, encodeType, path);
}

int32_t CRYPT_EAL_EncodeFileKeyEx(CRYPT_EAL_PkeyCtx *ealPKey, const BSL_Param *param, int32_t format, int32_t type,
    const char *path)
{
    return ProviderEncodeFileKey(NULL, NULL, ealPKey, NULL, param, format, type, path);
}

int32_t CRYPT_EAL_EncodeFileKey(CRYPT_EAL_PkeyCtx *ealPKey, const CRYPT_EncodeParam *encodeParam, int32_t format,
    int32_t type, const char *path)
{
    return ProviderEncodeFileKey(NULL, NULL, ealPKey, encodeParam, NULL, format, type, path);
}
#endif // HITLS_BSL_SAL_FILE

#endif // HITLS_CRYPTO_KEY_ENCODE

#endif // HITLS_CRYPTO_CODECSKEY
