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

#include <stdlib.h>
#include <string.h>
#include "hitls_build.h"
#include "bsl_err_internal.h"
#include "bsl_list.h"
#include "tls_binlog_id.h"
#include "hitls_error.h"
#include "hitls_type.h"
#include "hitls_cert_type.h"
#include "tls_config.h"
#include "cert_method.h"
#include "cert_mgr.h"
#include "cert.h"
#include "bsl_types.h"
#if defined(HITLS_TLS_MTC) && defined(HITLS_BSL_SAL_FILE)
#include "sal_file.h"
#endif
#ifdef HITLS_TLS_FEATURE_SECURITY
#include "security.h"
#endif
#if defined(HITLS_TLS_CONFIG_CERT_VERIFY_LOCATION) && (defined(HITLS_TLS_CALLBACK_CERT) || defined(HITLS_TLS_FEATURE_PROVIDER))
#define MAX_PATH_LEN 4096
#endif

#ifdef HITLS_TLS_FEATURE_SECURITY
static int32_t CheckCertSecuritylevel(HITLS_Config *config, HITLS_CERT_X509 *cert, bool isCACert)
{
    CERT_MgrCtx *mgrCtx = config->certMgrCtx;
    if (mgrCtx == NULL) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_UNREGISTERED_CALLBACK, BINLOG_ID16550, "unregistered callback");
    }

    HITLS_CERT_Key *pubkey = NULL;
    int32_t ret = SAL_CERT_X509Ctrl(config, cert, CERT_CTRL_GET_PUB_KEY, NULL, (void *)&pubkey);
    if (ret != HITLS_SUCCESS) {
        return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16551, "GET_PUB_KEY fail");
    }
    do {
        int32_t secBits = 0;
        (void)SAL_CERT_KeyCtrl(config, pubkey, CERT_KEY_CTRL_GET_SECBITS, NULL, (void *)&secBits);

        if (isCACert == true) {
            ret = SECURITY_CfgCheck(config, HITLS_SECURITY_SECOP_CA_KEY, secBits, 0, cert);
            if (ret != SECURITY_SUCCESS) {
                (void)RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16552, "CfgCheck fail");
                ret = HITLS_CERT_ERR_CA_KEY_WITH_INSECURE_SECBITS;
                break;
            }
        } else {
            ret = SECURITY_CfgCheck(config, HITLS_SECURITY_SECOP_EE_KEY, secBits, 0, cert);
            if (ret != SECURITY_SUCCESS) {
                (void)RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16553, "CfgCheck fail");
                ret = HITLS_CERT_ERR_EE_KEY_WITH_INSECURE_SECBITS;
                break;
            }
        }

        int32_t signAlg = 0;
        ret = SAL_CERT_X509Ctrl(config, cert, CERT_CTRL_GET_SIGN_ALGO, NULL, (void *)&signAlg);
        if (ret != HITLS_SUCCESS) {
            (void)RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16554, "GET_SIGN_ALGO fail");
            break;
        }

#ifdef HITLS_TLS_MTC
        if (signAlg == CERT_SIG_SCHEME_MTC) {
            ret = config->isMtcSupport ? HITLS_SUCCESS : HITLS_CERT_ERR_INSECURE_SIG_ALG;
            break;
        }
#endif
        ret = SECURITY_CfgCheck(config, HITLS_SECURITY_SECOP_SIGALG_CHECK, 0, signAlg, NULL);
        if (ret != SECURITY_SUCCESS) {
            (void)RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16555, "CfgCheck fail");
            ret = HITLS_CERT_ERR_INSECURE_SIG_ALG;
            break;
        }
        ret = HITLS_SUCCESS;
    } while (false);
    SAL_CERT_KeyFree(mgrCtx, pubkey);
    return ret;
}
#endif

int32_t HITLS_CFG_SetVerifyStore(HITLS_Config *config, HITLS_CERT_Store *store, bool isClone)
{
    if (config == NULL || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Store *newStore = NULL;
    if (isClone && store != NULL) {
        newStore = SAL_CERT_StoreDup(config->certMgrCtx, store);
        if (newStore == NULL) {
            return HITLS_CERT_ERR_STORE_DUP;
        }
    } else {
        newStore = store;
    }

    int32_t ret = SAL_CERT_SetVerifyStore(config->certMgrCtx, newStore);
    if (ret != HITLS_SUCCESS) {
        if (isClone && newStore != NULL) {
            SAL_CERT_StoreFree(config->certMgrCtx, newStore);
        }
    }
    return ret;
}

HITLS_CERT_Store *HITLS_CFG_GetVerifyStore(const HITLS_Config *config)
{
    if (config == NULL) {
        return NULL;
    }

    return SAL_CERT_GET_VERIFY_STORE_EX(config->certMgrCtx);
}

int32_t HITLS_CFG_SetChainStore(HITLS_Config *config, HITLS_CERT_Store *store, bool isClone)
{
    if (config == NULL || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Store *newStore = NULL;
    if (isClone && store != NULL) {
        newStore = SAL_CERT_StoreDup(config->certMgrCtx, store);
        if (newStore == NULL) {
            return HITLS_CERT_ERR_STORE_DUP;
        }
    } else {
        newStore = store;
    }

    int32_t ret = SAL_CERT_SetChainStore(config->certMgrCtx, newStore);
    if (ret != HITLS_SUCCESS) {
        if (isClone && newStore != NULL) {
            SAL_CERT_StoreFree(config->certMgrCtx, newStore);
        }
    }
    return ret;
}

HITLS_CERT_Store *HITLS_CFG_GetChainStore(const HITLS_Config *config)
{
    if (config == NULL) {
        return NULL;
    }

    return SAL_CERT_GET_CHAIN_STORE_EX(config->certMgrCtx);
}

int32_t HITLS_CFG_SetCertStore(HITLS_Config *config, HITLS_CERT_Store *store, bool isClone)
{
    if (config == NULL || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Store *newStore = NULL;
    if (isClone && store != NULL) {
        newStore = SAL_CERT_StoreDup(config->certMgrCtx, store);
        if (newStore == NULL) {
            return HITLS_CERT_ERR_STORE_DUP;
        }
    } else {
        newStore = store;
    }

    int32_t ret = SAL_CERT_SetCertStore(config->certMgrCtx, newStore);
    if (ret != HITLS_SUCCESS) {
        if (isClone && newStore != NULL) {
            SAL_CERT_StoreFree(config->certMgrCtx, newStore);
        }
    }
    return ret;
}

HITLS_CERT_Store *HITLS_CFG_GetCertStore(const HITLS_Config *config)
{
    if (config == NULL) {
        return NULL;
    }

    return SAL_CERT_GET_CERT_STORE_EX(config->certMgrCtx);
}

int32_t HITLS_CFG_SetDefaultPasswordCb(HITLS_Config *config, HITLS_PasswordCb cb)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    return SAL_CERT_SetDefaultPasswordCb(config->certMgrCtx, cb);
}

HITLS_PasswordCb HITLS_CFG_GetDefaultPasswordCb(HITLS_Config *config)
{
    if (config == NULL) {
        return NULL;
    }

    return SAL_CERT_GET_DEFAULT_PWD_CB(config->certMgrCtx);
}

int32_t HITLS_CFG_SetDefaultPasswordCbUserdata(HITLS_Config *config, void *userdata)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    return SAL_CERT_SetDefaultPasswordCbUserdata(config->certMgrCtx, userdata);
}

void *HITLS_CFG_GetDefaultPasswordCbUserdata(HITLS_Config *config)
{
    if (config == NULL) {
        return NULL;
    }

    return SAL_CERT_GET_DEFAULT_PWD_CB_USRDATA(config->certMgrCtx);
}

static int32_t CFG_SetCertificate(HITLS_Config *config, HITLS_CERT_X509 *cert, bool isClone, bool isTlcpEncCert)
{
    if (config == NULL || cert == NULL) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_X509 *newCert = cert;
    if (isClone) {
        newCert = SAL_CERT_X509Dup(config->certMgrCtx, cert);
        if (newCert == NULL) {
            return HITLS_CERT_ERR_X509_DUP;
        }
    }

    int32_t ret = SAL_CERT_SetCurrentCert(config, newCert, isTlcpEncCert);
    if (ret != HITLS_SUCCESS) {
        if (isClone) {
            SAL_CERT_X509Free(newCert);
        }
    }
    return ret;
}

int32_t HITLS_CFG_SetCertificate(HITLS_Config *config, HITLS_CERT_X509 *cert, bool isClone)
{
    if (config == NULL || cert == NULL || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }
#ifdef HITLS_TLS_FEATURE_SECURITY
    int32_t ret = CheckCertSecuritylevel(config, cert, false);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif
    return CFG_SetCertificate(config, cert, isClone, false);
}
#ifdef HITLS_TLS_CONFIG_CERT_LOAD_FILE
int32_t HITLS_CFG_LoadCertFile(HITLS_Config *config, const char *file, HITLS_ParseFormat format)
{
    if (config == NULL || file == NULL || strlen(file) == 0) {
        return HITLS_NULL_INPUT;
    }
    int32_t ret;
    HITLS_CERT_X509 *cert = SAL_CERT_X509Parse(LIBCTX_FROM_CONFIG(config),
        ATTRIBUTE_FROM_CONFIG(config), config, (const uint8_t *)file, (uint32_t)strlen(file),
        TLS_PARSE_TYPE_FILE, format);
    if (cert == NULL) {
        return HITLS_CFG_ERR_LOAD_CERT_FILE;
    }
#ifdef HITLS_TLS_FEATURE_SECURITY
    ret = CheckCertSecuritylevel(config, cert, false);
    if (ret != HITLS_SUCCESS) {
        SAL_CERT_X509Free(cert);
        return ret;
    }
#endif
    ret = SAL_CERT_SetCurrentCert(config, cert, false);
    if (ret != HITLS_SUCCESS) {
        SAL_CERT_X509Free(cert);
    }
    return ret;
}
#endif /* HITLS_TLS_CONFIG_CERT_LOAD_FILE */

int32_t HITLS_CFG_LoadCertBuffer(HITLS_Config *config, const uint8_t *buf, uint32_t bufLen, HITLS_ParseFormat format)
{
    if (config == NULL || buf == NULL || bufLen == 0) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_X509 *newCert = SAL_CERT_X509Parse(LIBCTX_FROM_CONFIG(config),
        ATTRIBUTE_FROM_CONFIG(config), config, buf, bufLen, TLS_PARSE_TYPE_BUFF, format);
    if (newCert == NULL) {
        return HITLS_CFG_ERR_LOAD_CERT_BUFFER;
    }
    int ret = HITLS_SUCCESS;
#ifdef HITLS_TLS_FEATURE_SECURITY
    ret = CheckCertSecuritylevel(config, newCert, false);
    if (ret != HITLS_SUCCESS) {
        SAL_CERT_X509Free(newCert);
        return ret;
    }
#endif
    ret = SAL_CERT_SetCurrentCert(config, newCert, false);
    if (ret != HITLS_SUCCESS) {
        SAL_CERT_X509Free(newCert);
    }

    return ret;
}

HITLS_CERT_X509 *HITLS_CFG_GetCertificate(const HITLS_Config *config)
{
    if (config == NULL) {
        return NULL;
    }

    return SAL_CERT_GetCurrentCert(config->certMgrCtx);
}

static int32_t CFG_SetPrivateKey(HITLS_Config *config, HITLS_CERT_Key *privateKey, bool isClone,
    bool isTlcpEncCertPriKey)
{
    if (config == NULL || privateKey == NULL) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Key *newKey = NULL;
    if (isClone) {
        newKey = SAL_CERT_KeyDup(config->certMgrCtx, privateKey);
        if (newKey == NULL) {
            return HITLS_CERT_ERR_X509_DUP;
        }
    } else {
        newKey = privateKey;
    }

    int32_t ret = SAL_CERT_SetCurrentPrivateKey(config, newKey, isTlcpEncCertPriKey);
    if (ret != HITLS_SUCCESS) {
        if (isClone) {
            SAL_CERT_KeyFree(config->certMgrCtx, newKey);
        }
    }
    return ret;
}

#ifdef HITLS_TLS_PROTO_TLCP11
int32_t HITLS_CFG_SetTlcpPrivateKey(HITLS_Config *config, HITLS_CERT_Key *privateKey,
    bool isClone, bool isTlcpEncCertPriKey)
{
    return CFG_SetPrivateKey(config, privateKey, isClone, isTlcpEncCertPriKey);
}

int32_t HITLS_CFG_SetTlcpCertificate(HITLS_Config *config, HITLS_CERT_X509 *cert, bool isClone, bool isTlcpEncCert)
{
    return CFG_SetCertificate(config, cert, isClone, isTlcpEncCert);
}
#endif

int32_t HITLS_CFG_SetPrivateKey(HITLS_Config *config, HITLS_CERT_Key *privateKey, bool isClone)
{
    return CFG_SetPrivateKey(config, privateKey, isClone, false);
}

#ifdef HITLS_TLS_MTC
static int32_t LoadMtcCertAndKeyFromCertBuf(HITLS_Config *config, HITLS_MtcCertMode mode,
    const uint8_t *certBuf, uint32_t certBufLen, HITLS_ParseFormat certFormat,
    HITLS_CERT_Key *key, int32_t parseErr)
{
    uint8_t *propsBlob = NULL;
    uint32_t propsBlobLen = 0;
    HITLS_CERT_X509 *cert = NULL;

    if (certFormat == TLS_PARSE_FORMAT_PEM) {
        uint8_t *pemBuf = (uint8_t *)BSL_SAL_Malloc(certBufLen + 1u);
        if (pemBuf == NULL) {
            BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
            return HITLS_MEMALLOC_FAIL;
        }
        (void)memcpy(pemBuf, certBuf, certBufLen);
        pemBuf[certBufLen] = '\0';
#ifdef HITLS_BSL_PEM
        int32_t propsRet = TLS_MtcExtractCertPropertiesPem(pemBuf, certBufLen, &propsBlob, &propsBlobLen);
        if (propsRet != HITLS_PKI_SUCCESS && propsRet != HITLS_MTC_ERR_PROPS_ABSENT) {
            BSL_SAL_FREE(pemBuf);
            return propsRet;
        }
#endif
        cert = SAL_CERT_X509Parse(LIBCTX_FROM_CONFIG(config), ATTRIBUTE_FROM_CONFIG(config),
            config, pemBuf, certBufLen, TLS_PARSE_TYPE_BUFF, certFormat);
        BSL_SAL_FREE(pemBuf);
    } else {
        cert = SAL_CERT_X509Parse(LIBCTX_FROM_CONFIG(config), ATTRIBUTE_FROM_CONFIG(config),
            config, certBuf, certBufLen, TLS_PARSE_TYPE_BUFF, certFormat);
    }

    if (cert == NULL) {
        BSL_SAL_FREE(propsBlob);
        return parseErr;
    }

    int32_t ret = SAL_CERT_SetMtcCertAndKey(config, mode, cert, key, propsBlob, propsBlobLen, false);
    BSL_SAL_FREE(propsBlob);
    if (ret != HITLS_SUCCESS) {
        SAL_CERT_X509Free(cert);
    }
    return ret;
}

int32_t HITLS_CFG_SetMtcCertAndKey(HITLS_Config *config, HITLS_MtcCertMode mode,
    HITLS_CERT_X509 *cert, HITLS_CERT_Key *privateKey,
    const uint8_t *properties, uint32_t propertiesLen, bool isClone)
{
    return SAL_CERT_SetMtcCertAndKey(config, mode, cert, privateKey, properties, propertiesLen, isClone);
}

int32_t HITLS_CFG_LoadMtcCertAndKeyBuffer(HITLS_Config *config, HITLS_MtcCertMode mode,
    const uint8_t *certBuf, uint32_t certBufLen, HITLS_ParseFormat certFormat,
    const uint8_t *keyBuf, uint32_t keyBufLen, HITLS_ParseFormat keyFormat)
{
    if (config == NULL || certBuf == NULL || certBufLen == 0 || keyBuf == NULL || keyBufLen == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    if (config->certMgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_UNREGISTERED_CALLBACK);
        return HITLS_UNREGISTERED_CALLBACK;
    }

    HITLS_CERT_Key *key = NULL;
    if (keyFormat == TLS_PARSE_FORMAT_PEM) {
        uint8_t *keyPemBuf = (uint8_t *)BSL_SAL_Malloc(keyBufLen + 1u);
        if (keyPemBuf == NULL) {
            BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
            return HITLS_MEMALLOC_FAIL;
        }
        (void)memcpy(keyPemBuf, keyBuf, keyBufLen);
        keyPemBuf[keyBufLen] = '\0';
        key = SAL_CERT_KeyParse(config, keyPemBuf, keyBufLen, TLS_PARSE_TYPE_BUFF,
            SAL_CERT_GetParseFormatStr(keyFormat), NULL);
        BSL_SAL_ClearFree(keyPemBuf, keyBufLen + 1u);
    } else {
        key = SAL_CERT_KeyParse(config, keyBuf, keyBufLen, TLS_PARSE_TYPE_BUFF,
            SAL_CERT_GetParseFormatStr(keyFormat), NULL);
    }
    if (key == NULL) {
        return HITLS_CFG_ERR_LOAD_KEY_BUFFER;
    }

    int32_t ret = LoadMtcCertAndKeyFromCertBuf(config, mode, certBuf, certBufLen, certFormat,
        key, HITLS_CFG_ERR_LOAD_CERT_BUFFER);
    if (ret != HITLS_SUCCESS) {
        SAL_CERT_KeyFree(config->certMgrCtx, key);
    }
    return ret;
}

int32_t HITLS_CFG_LoadMtcCertAndKeyFile(HITLS_Config *config, HITLS_MtcCertMode mode,
    const char *certFile, HITLS_ParseFormat certFormat,
    const char *keyFile, HITLS_ParseFormat keyFormat)
{
    if (config == NULL || certFile == NULL || strlen(certFile) == 0 ||
        keyFile == NULL || strlen(keyFile) == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    if (config->certMgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_UNREGISTERED_CALLBACK);
        return HITLS_UNREGISTERED_CALLBACK;
    }
#if defined(HITLS_TLS_CONFIG_CERT_LOAD_FILE) && defined(HITLS_BSL_SAL_FILE)
    uint8_t *certData = NULL;
    uint32_t certDataLen = 0;
    int32_t ret = BSL_SAL_ReadFile(certFile, &certData, &certDataLen);
    if (ret != BSL_SUCCESS || certData == NULL || certDataLen == 0) {
        BSL_SAL_FREE(certData);
        BSL_ERR_PUSH_ERROR(HITLS_CFG_ERR_LOAD_CERT_FILE);
        return HITLS_CFG_ERR_LOAD_CERT_FILE;
    }

    HITLS_CERT_Key *key = SAL_CERT_KeyParse(config, (const uint8_t *)keyFile, (uint32_t)strlen(keyFile),
        TLS_PARSE_TYPE_FILE, SAL_CERT_GetParseFormatStr(keyFormat), NULL);
    if (key == NULL) {
        BSL_SAL_FREE(certData);
        return HITLS_CFG_ERR_LOAD_KEY_FILE;
    }

    ret = LoadMtcCertAndKeyFromCertBuf(config, mode, certData, certDataLen, certFormat,
        key, HITLS_CFG_ERR_LOAD_CERT_FILE);
    BSL_SAL_FREE(certData);
    if (ret != HITLS_SUCCESS) {
        SAL_CERT_KeyFree(config->certMgrCtx, key);
    }
    return ret;
#else
    (void)mode;
    (void)certFormat;
    (void)keyFormat;
    BSL_ERR_PUSH_ERROR(HITLS_CFG_ERR_LOAD_CERT_FILE);
    return HITLS_CFG_ERR_LOAD_CERT_FILE;
#endif
}

int32_t HITLS_CFG_SetMtcTrustStore(HITLS_Config *config, const HITLS_MTC_TrustStore *store)
{
    if (config == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    return SAL_CERT_CtrlVerifyParams(config, NULL, CERT_STORE_CTRL_SET_MTC_TRUST_STORE,
        (void *)(uintptr_t)store, NULL);
}
#endif /* HITLS_TLS_MTC */

#ifdef HITLS_TLS_CONFIG_CERT_LOAD_FILE
int32_t HITLS_CFG_ProviderLoadKeyFile(HITLS_Config *config, const char *file, const char *format, const char *type)
{
    if (config == NULL || file == NULL || strlen(file) == 0) {
        return HITLS_NULL_INPUT;
    }
    HITLS_CERT_Key *newKey = SAL_CERT_KeyParse(config, (const uint8_t *)file, (uint32_t)strlen(file),
        TLS_PARSE_TYPE_FILE, format, type);
    if (newKey == NULL) {
        return HITLS_CFG_ERR_LOAD_KEY_FILE;
    }

    int32_t ret = SAL_CERT_SetCurrentPrivateKey(config, newKey, false);
    if (ret != HITLS_SUCCESS) {
        SAL_CERT_KeyFree(config->certMgrCtx, newKey);
    }
    return ret;
}

int32_t HITLS_CFG_LoadKeyFile(HITLS_Config *config, const char *file, HITLS_ParseFormat format)
{
    if (config == NULL || file == NULL || strlen(file) == 0) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Key *newKey = SAL_CERT_KeyParse(config, (const uint8_t *)file, (uint32_t)strlen(file),
        TLS_PARSE_TYPE_FILE, SAL_CERT_GetParseFormatStr(format), NULL);
    if (newKey == NULL) {
        return HITLS_CFG_ERR_LOAD_KEY_FILE;
    }

    int32_t ret = SAL_CERT_SetCurrentPrivateKey(config, newKey, false);
    if (ret != HITLS_SUCCESS) {
        SAL_CERT_KeyFree(config->certMgrCtx, newKey);
    }
    return ret;
}
#endif /* HITLS_TLS_CONFIG_CERT_LOAD_FILE */

int32_t HITLS_CFG_ProviderLoadKeyBuffer(HITLS_Config *config, const uint8_t *buf, uint32_t bufLen, const char *format,
    const char *type)
{
    if (config == NULL || buf == NULL || bufLen == 0) {
        return HITLS_NULL_INPUT;
    }
    HITLS_CERT_Key *newKey = SAL_CERT_KeyParse(config, buf, bufLen, TLS_PARSE_TYPE_BUFF, format, type);
    if (newKey == NULL) {
        return HITLS_CFG_ERR_LOAD_KEY_BUFFER;
    }

    int32_t ret = SAL_CERT_SetCurrentPrivateKey(config, newKey, false);
    if (ret != HITLS_SUCCESS) {
        SAL_CERT_KeyFree(config->certMgrCtx, newKey);
    }
    return ret;
}

int32_t HITLS_CFG_LoadKeyBuffer(HITLS_Config *config, const uint8_t *buf, uint32_t bufLen, HITLS_ParseFormat format)
{
    if (config == NULL || buf == NULL || bufLen == 0) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Key *newKey = SAL_CERT_KeyParse(config, buf, bufLen, TLS_PARSE_TYPE_BUFF,
        SAL_CERT_GetParseFormatStr(format), NULL);
    if (newKey == NULL) {
        return HITLS_CFG_ERR_LOAD_KEY_BUFFER;
    }

    int32_t ret = SAL_CERT_SetCurrentPrivateKey(config, newKey, false);
    if (ret != HITLS_SUCCESS) {
        SAL_CERT_KeyFree(config->certMgrCtx, newKey);
    }
    return ret;
}

HITLS_CERT_Key *HITLS_CFG_GetPrivateKey(HITLS_Config *config)
{
    if (config == NULL) {
        return NULL;
    }

    return SAL_CERT_GetCurrentPrivateKey(config->certMgrCtx, false);
}

int32_t HITLS_CFG_CheckPrivateKey(HITLS_Config *config)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    CERT_MgrCtx *certMgrCtx = config->certMgrCtx;
    if (certMgrCtx == NULL) {
        /* If no certificate callback is registered, the certificate management module will not initialized. */
        return HITLS_UNREGISTERED_CALLBACK;
    }

    HITLS_CERT_X509 *cert = SAL_CERT_GetCurrentCert(certMgrCtx);
    if (cert == NULL) {
        /* no certificate is added */
        return HITLS_CONFIG_NO_CERT;
    }

    HITLS_CERT_Key *privateKey = SAL_CERT_GetCurrentPrivateKey(certMgrCtx, false);
    if (privateKey == NULL) {
        /* no private key is added */
        return HITLS_CONFIG_NO_PRIVATE_KEY;
    }

    return SAL_CERT_CheckPrivateKey(config, cert, privateKey);
}

int32_t HITLS_CFG_AddChainCert(HITLS_Config *config, HITLS_CERT_X509 *cert, bool isClone)
{
    if (config == NULL || cert == NULL || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }
    int32_t ret;
#ifdef HITLS_TLS_FEATURE_SECURITY
    ret = CheckCertSecuritylevel(config, cert, true);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif
    HITLS_CERT_X509 *newCert = cert;
    if (isClone) {
        newCert = SAL_CERT_X509Dup(config->certMgrCtx, cert);
        if (newCert == NULL) {
            return HITLS_CERT_ERR_X509_DUP;
        }
    }

    ret = SAL_CERT_AddChainCert(config->certMgrCtx, newCert);
    if (ret != HITLS_SUCCESS) {
        if (isClone) {
            SAL_CERT_X509Free(newCert);
        }
    }
    return ret;
}

int32_t HITLS_CFG_AddCertToStore(HITLS_Config *config, HITLS_CERT_X509 *cert, HITLS_CERT_StoreType storeType,
    bool isClone)
{
    if (config == NULL || cert == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Store *store = NULL;
    switch (storeType) {
        case TLS_CERT_STORE_TYPE_DEFAULT:
            store = SAL_CERT_GET_CERT_STORE_EX(config->certMgrCtx);
            break;
        case TLS_CERT_STORE_TYPE_VERIFY:
            store = SAL_CERT_GET_VERIFY_STORE_EX(config->certMgrCtx);
            break;
        case TLS_CERT_STORE_TYPE_CHAIN:
            store = SAL_CERT_GET_CHAIN_STORE_EX(config->certMgrCtx);
            break;
        default:
            return HITLS_CERT_ERR_INVALID_STORE_TYPE;
    }
    if (store == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16556, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "store null", 0, 0, 0, 0);
        return HITLS_CERT_ERR_X509_DUP;
    }

    HITLS_CERT_X509 *newCert = cert;
    if (isClone) {
        newCert = SAL_CERT_X509Dup(config->certMgrCtx, cert);
        if (newCert == NULL) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16557, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "X509Dup fail", 0, 0, 0, 0);
            return HITLS_CERT_ERR_X509_DUP;
        }
    }

    int32_t ret = SAL_CERT_StoreCtrl(config, store, CERT_STORE_CTRL_ADD_CERT_LIST, newCert, NULL);
    if (ret != HITLS_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        if (isClone) {
            SAL_CERT_X509Free(newCert);
        }
    }

    return ret;
}

HITLS_CERT_X509 *HITLS_CFG_ParseCert(HITLS_Config *config, const uint8_t *buf, uint32_t len,
    HITLS_ParseType type, HITLS_ParseFormat format)
{
    if (config == NULL || buf == NULL || len == 0) {
        return NULL;
    }

    HITLS_CERT_X509 *newCert = SAL_CERT_X509Parse(LIBCTX_FROM_CONFIG(config),
        ATTRIBUTE_FROM_CONFIG(config), config, buf, len, type, format);
    if (newCert == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17158, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "X509Parse fail", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_CFG_ERR_LOAD_CERT_BUFFER);
        return NULL;
    }

    return newCert;
}

HITLS_CERT_Key *HITLS_CFG_ProviderParseKey(HITLS_Config *config, const uint8_t *buf, uint32_t len,
    HITLS_ParseType type, const char *format, const char *encodeType)
{
    if (config == NULL || buf == NULL || len == 0) {
        return NULL;
    }

    HITLS_CERT_Key *newKey = SAL_CERT_KeyParse(config, buf, len, type, format, encodeType);
    if (newKey == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17165, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "Provider KeyParse fail", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_CFG_ERR_LOAD_KEY_BUFFER);
        return NULL;
    }

    return newKey;
}

HITLS_CERT_Key *HITLS_CFG_ParseKey(HITLS_Config *config, const uint8_t *buf, uint32_t len,
    HITLS_ParseType type, HITLS_ParseFormat format)
{
    if (config == NULL || buf == NULL || len == 0) {
        return NULL;
    }

    HITLS_CERT_Key *newKey = SAL_CERT_KeyParse(config, buf, len, type,
        SAL_CERT_GetParseFormatStr(format), NULL);
    if (newKey == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17164, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "KeyParse fail", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_CFG_ERR_LOAD_KEY_BUFFER);
        return NULL;
    }

    return newKey;
}
int32_t HITLS_CFG_SetCurrentCert(HITLS_Config *config, long option)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    return SAL_CERT_SetActiveCert(config->certMgrCtx, option);
}

HITLS_CERT_Chain *HITLS_CFG_GetChainCerts(HITLS_Config *config)
{
    if (config == NULL) {
        return NULL;
    }

    return SAL_CERT_GetCurrentChainCerts(config->certMgrCtx);
}


int32_t HITLS_CFG_ClearChainCerts(HITLS_Config *config)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    SAL_CERT_ClearCurrentChainCerts(config->certMgrCtx);
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_AddExtraChainCert(HITLS_Config *config, HITLS_CERT_X509 *cert)
{
    if (config == NULL || cert == NULL) {
        return HITLS_NULL_INPUT;
    }

    return SAL_CERT_AddExtraChainCert(config->certMgrCtx, cert);
}

HITLS_CERT_Chain *HITLS_CFG_GetExtraChainCerts(HITLS_Config *config)
{
    if (config == NULL) {
        return NULL;
    }

    return SAL_CERT_GetExtraChainCerts(config->certMgrCtx, false);
}

int32_t HITLS_CFG_ClearExtraChainCerts(HITLS_Config *config)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    SAL_CERT_ClearExtraChainCerts(config->certMgrCtx);
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_RemoveCertAndKey(HITLS_Config *config)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    SAL_CERT_ClearCertAndKey(config->certMgrCtx);
    return HITLS_SUCCESS;
}

#ifdef HITLS_TLS_CONFIG_CERT_CALLBACK
int32_t HITLS_CFG_SetVerifyCb(HITLS_Config *config, HITLS_VerifyCb callback)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    return SAL_CERT_SetVerifyCb(config->certMgrCtx, callback);
}

HITLS_VerifyCb HITLS_CFG_GetVerifyCb(HITLS_Config *config)
{
    if (config == NULL) {
        return NULL;
    }

    return SAL_CERT_GET_VERIIFY_CB(config->certMgrCtx);
}
#endif /* HITLS_TLS_CONFIG_CERT_CALLBACK */

#ifdef HITLS_TLS_FEATURE_CERT_CB
int32_t HITLS_CFG_SetCertCb(HITLS_Config *config, HITLS_CertCb certCb, void *arg)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    return SAL_CERT_SetCertCb(config->certMgrCtx, certCb, arg);
}
#endif /* HITLS_TLS_FEATURE_CERT_CB */

#ifdef HITLS_TLS_FEATURE_CERT_MODE_VERIFY_PEER
int32_t HITLS_CFG_SetVerifyNoneSupport(HITLS_Config *config, bool support)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    config->isSupportVerifyNone = support;

    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetVerifyNoneSupport(HITLS_Config *config, bool *isSupport)
{
    if (config == NULL || isSupport == NULL) {
        return HITLS_NULL_INPUT;
    }

    *isSupport = config->isSupportVerifyNone;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_CERT_MODE_VERIFY_PEER */

#ifdef HITLS_TLS_FEATURE_CERT_MODE_CLIENT_VERIFY
int32_t HITLS_CFG_GetClientVerifySupport(HITLS_Config *config, bool *isSupport)
{
    if (config == NULL || isSupport == NULL) {
        return HITLS_NULL_INPUT;
    }

    *isSupport = config->isSupportClientVerify;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetNoClientCertSupport(HITLS_Config *config, bool *isSupport)
{
    if (config == NULL || isSupport == NULL) {
        return HITLS_NULL_INPUT;
    }

    *isSupport = config->isSupportNoClientCert;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_SetClientVerifySupport(HITLS_Config *config, bool support)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    config->isSupportClientVerify = support;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_SetNoClientCertSupport(HITLS_Config *config, bool support)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->isSupportNoClientCert = support;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_CERT_MODE_CLIENT_VERIFY */

#ifdef HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES
static void HitlsTrustedCANodeFree(void *caNode)
{
    if (caNode == NULL) {
        return;
    }
    HITLS_TrustedCANode *newCaNode = (HITLS_TrustedCANode *)caNode;
    BSL_SAL_FREE(newCaNode->data);
    BSL_SAL_Free(newCaNode);
}

void HITLS_CFG_ClearCAList(HITLS_Config *config)
{
    if (config == NULL) {
        return;
    }
    BSL_LIST_FREE(config->caList, HitlsTrustedCANodeFree);
    return;
}

int32_t HITLS_CFG_AddCAIndication(HITLS_Config *config, HITLS_TrustedCAType caType, const uint8_t *data, uint32_t len)
{
    if ((config == NULL) || (data == NULL) || (len == 0)) {
        return HITLS_NULL_INPUT;
    }

    HITLS_TrustedCANode *newCaNode = BSL_SAL_Calloc(1u, sizeof(HITLS_TrustedCANode));
    if (newCaNode == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16558, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "Calloc fail", 0, 0, 0, 0);
        return HITLS_MEMALLOC_FAIL;
    }
    newCaNode->caType = caType;
    if (len >= UINT16_MAX) {
        BSL_SAL_FREE(newCaNode);
        return HITLS_CONFIG_INVALID_LENGTH;
    }
    newCaNode->data = BSL_SAL_Dump(data, len);
    if (newCaNode->data == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16559, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "Dump fail", 0, 0, 0, 0);
        BSL_SAL_FREE(newCaNode);
        return HITLS_MEMALLOC_FAIL;
    }
    newCaNode->dataSize = len;

    if (config->caList == NULL) {
        config->caList = BSL_LIST_New(sizeof(HITLS_TrustedCANode *));
        if (config->caList == NULL) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16560, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "LIST_New fail", 0, 0, 0, 0);
            BSL_SAL_FREE(newCaNode->data);
            BSL_SAL_FREE(newCaNode);
            return HITLS_MEMALLOC_FAIL;
        }
    }

    /* tail insertion */
    int32_t ret = (int32_t)BSL_LIST_AddElement((BslList *)config->caList, newCaNode, BSL_LIST_POS_END);
    if (ret != 0) {
        BSL_SAL_FREE(newCaNode->data);
        BSL_SAL_FREE(newCaNode);
    }
    return ret;
}
HITLS_TrustedCAList *HITLS_CFG_GetCAList(const HITLS_Config *config)
{
    if (config == NULL) {
        return NULL;
    }
    return config->caList;
}

int32_t HITLS_CFG_SetCAList(HITLS_Config *config, HITLS_TrustedCAList *list)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    if (config->caList != NULL) {
        HITLS_CFG_ClearCAList(config);
    }
    config->caList = list;

    return HITLS_SUCCESS;
}

#if defined(HITLS_TLS_CALLBACK_CERT) || defined(HITLS_TLS_FEATURE_PROVIDER)
static int32_t CreateAndAddTrustedCANode(HITLS_Config *config, HITLS_CERT_X509 *cert, HITLS_TrustedCANode *caNode,
                                         HITLS_TrustedCAList *list)
{
    int32_t ret;
    BSL_Buffer nodeBuffer = {0};
#ifdef HITLS_TLS_FEATURE_SECURITY
    ret = CheckCertSecuritylevel(config, cert, true);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif
    ret = SAL_CERT_X509Ctrl(config, cert, CERT_CTRL_GET_ENCODE_SUBJECT_DN, NULL, (void *)&nodeBuffer);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    caNode->caType = HITLS_TRUSTED_CA_X509_NAME;
    caNode->data = nodeBuffer.data;
    caNode->dataSize = nodeBuffer.dataLen;
    ret = BSL_LIST_AddElement(list, caNode, BSL_LIST_POS_END);
    if (ret != BSL_SUCCESS) {
        return ret;
    }
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_ParseCAList(HITLS_Config *config, const char *input, uint32_t inputLen, HITLS_ParseType inputType,
                              HITLS_ParseFormat format, HITLS_TrustedCAList **caList)
{
    if (config == NULL || input == NULL || inputLen == 0 || caList == NULL) {
        return HITLS_NULL_INPUT;
    }
    int32_t ret;
    HITLS_TrustedCANode *newCaNode = NULL;
    HITLS_CERT_Chain *certList =
        SAL_CERT_X509ParseBundleFile(config, (const uint8_t *)input, inputLen, inputType, format);
    if (certList == NULL) {
        return HITLS_CFG_ERR_LOAD_CERT_FILE;
    }
    HITLS_CERT_X509 *tempCert = (HITLS_CERT_X509 *)BSL_LIST_FirstNodeData(certList);
    if (tempCert == NULL) {
        SAL_CERT_ChainFree(certList);
        return HITLS_CFG_ERR_LOAD_CERT_FILE;
    }
    HITLS_TrustedCAList *list = BSL_LIST_New(sizeof(HITLS_TrustedCANode *));
    if (list == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17366, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "LIST_New fail", 0, 0, 0, 0);
        ret = HITLS_MEMALLOC_FAIL;
        goto ERR;
    }
    for (BslListNode *certNode = BSL_LIST_FirstNode(certList); certNode != NULL;
        certNode = BSL_LIST_GetNextNode(certList, certNode)) {
        tempCert = (HITLS_CERT_X509 *)BSL_LIST_GetData(certNode);
        newCaNode = BSL_SAL_Calloc(1u, sizeof(HITLS_TrustedCANode));
        if (newCaNode == NULL) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17367, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "Calloc fail", 0, 0, 0,
                                  0);
            ret = HITLS_MEMALLOC_FAIL;
            goto ERR;
        }
        ret = CreateAndAddTrustedCANode(config, tempCert, newCaNode, list);
        if (ret != HITLS_SUCCESS) {
            goto ERR;
        }
    }
    *caList = list;
    SAL_CERT_ChainFree(certList);
    return ret;
ERR:
    SAL_CERT_ChainFree(certList);
    BSL_LIST_FREE(list, HitlsTrustedCANodeFree);
    if (newCaNode != NULL) {
        BSL_SAL_Free(newCaNode->data);
    }
    BSL_SAL_Free(newCaNode);
    return ret;
}
#endif /* HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES */
#endif /* HITLS_TLS_CALLBACK_CERT && HITLS_TLS_FEATURE_PROVIDER */

#ifdef HITLS_TLS_CONFIG_CERT_BUILD_CHAIN
static void FreeCertList(HITLS_CERT_X509 **certList, uint32_t certNum)
{
    if (certList == NULL) {
        return;
    }
    for (uint32_t i = 0; i < certNum; i++) {
        SAL_CERT_X509Free(certList[i]);
    }
}

static int32_t CFG_BuildCertChain(HITLS_Config *config, HITLS_CERT_Store *store, HITLS_CERT_X509 *cert,
    HITLS_BUILD_CHAIN_FLAG flag)
{
    CERT_MgrCtx *mgrCtx = config->certMgrCtx;
    HITLS_CERT_X509 *certList[TLS_DEFAULT_VERIFY_DEPTH] = {0};
    uint32_t certNum = TLS_DEFAULT_VERIFY_DEPTH;
    int32_t ret = SAL_CERT_BuildChain(config, store, cert, certList, &certNum);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    if ((flag & HITLS_BUILD_CHAIN_FLAG_NO_ROOT) != 0) {
        if (certNum > 0) {
            bool isSelfSigned = false;
            ret =
                SAL_CERT_X509Ctrl(config, certList[certNum - 1], CERT_CTRL_IS_SELF_SIGNED, NULL, (void *)&isSelfSigned);
            if (ret != HITLS_SUCCESS) {
                FreeCertList(certList, certNum);
                return ret;
            }
            if (isSelfSigned) {
                SAL_CERT_X509Free(certList[certNum - 1]);
                certNum--;
            }
        }
    }

#ifdef HITLS_TLS_FEATURE_SECURITY
    ret = CheckCertSecuritylevel(config, cert, false);
    if (ret != HITLS_SUCCESS) {
        FreeCertList(certList, certNum);
        return ret;
    }
#endif
    SAL_CERT_ClearCurrentChainCerts(mgrCtx);
    for (uint32_t i = 1; i < certNum; i++) {
#ifdef HITLS_TLS_FEATURE_SECURITY
        ret = CheckCertSecuritylevel(config, certList[i], true);
        if (ret != HITLS_SUCCESS) {
            FreeCertList(certList, certNum);
            return ret;
        }
#endif
        HITLS_CERT_X509 *tempCert = SAL_CERT_X509Ref(mgrCtx, certList[i]);
        ret = SAL_CERT_AddChainCert(mgrCtx, tempCert);
        if (ret != HITLS_SUCCESS) {
            SAL_CERT_X509Free(tempCert);
            FreeCertList(certList, certNum);
            return ret;
        }
    }
    FreeCertList(certList, certNum);
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_BuildCertChain(HITLS_Config *config, HITLS_BUILD_CHAIN_FLAG flag)
{
    if (config == NULL || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }

    CERT_MgrCtx *mgrCtx = config->certMgrCtx;
    int32_t ret = HITLS_SUCCESS;
    HITLS_CERT_X509 *cert = SAL_CERT_GetCurrentCert(mgrCtx);
    if (cert == NULL) {
        /* no certificate is added */
        return HITLS_CONFIG_NO_CERT;
    }
    HITLS_CERT_Store *store = NULL;
    if ((flag & HITLS_BUILD_CHAIN_FLAG_CHECK) != 0) {
        HITLS_CERT_Chain *chainCertList = SAL_CERT_GetCurrentChainCerts(mgrCtx);
        if (chainCertList == NULL) {
            return HITLS_SUCCESS;
        }
        store = SAL_CERT_StoreNew(mgrCtx);
        if (store == NULL) {
            return HITLS_MEMALLOC_FAIL;
        }
        for (BslListNode *certNode = BSL_LIST_FirstNode(chainCertList); certNode != NULL;
            certNode = BSL_LIST_GetNextNode(chainCertList, certNode)) {
            HITLS_CERT_X509 *tempCert = (HITLS_CERT_X509 *)BSL_LIST_GetData(certNode);
            HITLS_CERT_X509 *refCert = SAL_CERT_X509Ref(mgrCtx, tempCert);
            ret = SAL_CERT_StoreCtrl(config, store, CERT_STORE_CTRL_ADD_CERT_LIST, refCert, NULL);
            if (ret != HITLS_SUCCESS) {
                SAL_CERT_X509Free(refCert);
                SAL_CERT_StoreFree(mgrCtx, store);
                return ret;
            }
        }
    } else {
        HITLS_CERT_Store *chainStore = SAL_CERT_GET_CHAIN_STORE(mgrCtx);
        HITLS_CERT_Store *certStore = SAL_CERT_GET_CERT_STORE(mgrCtx);
        store = (chainStore != NULL) ? chainStore : certStore;
        if (store == NULL) {
            SAL_CERT_ClearCurrentChainCerts(mgrCtx);
            return HITLS_SUCCESS;
        }
    }

    ret = CFG_BuildCertChain(config, store, cert, flag);
    if ((flag & HITLS_BUILD_CHAIN_FLAG_CHECK) != 0) {
        SAL_CERT_StoreFree(mgrCtx, store);
    }
    return ret;
}
#endif

static bool IsSetVerifyParamCmd(uint32_t cmd)
{
    switch (cmd) {
        case CERT_STORE_CTRL_SET_VERIFY_DEPTH:
        case CERT_STORE_CTRL_SET_VERIFY_FLAGS:
        case CERT_STORE_CTRL_SET_HOST_FLAG:
        case CERT_STORE_CTRL_SET_HOST:
        case CERT_STORE_CTRL_ADD_HOST:
        case CERT_STORE_CTRL_SET_URI_ID:
        case CERT_STORE_CTRL_ADD_URI_ID:
        case CERT_STORE_CTRL_SET_SRV_ID:
        case CERT_STORE_CTRL_ADD_SRV_ID:
            return true;
        default:
            return false;
    }
}

static bool IsGetVerifyParamCmd(uint32_t cmd)
{
    switch (cmd) {
        case CERT_STORE_CTRL_GET_VERIFY_DEPTH:
        case CERT_STORE_CTRL_GET_VERIFY_FLAGS:
        case CERT_STORE_CTRL_GET_PEERNAME:
            return true;
        default:
            return false;
    }
}

int32_t HITLS_CFG_CtrlSetVerifyParams(
    HITLS_Config *config, HITLS_CERT_Store *store, uint32_t cmd, int64_t in, void *inArg)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    if (!IsSetVerifyParamCmd(cmd)) {
        BSL_ERR_PUSH_ERROR(HITLS_CERT_CTRL_ERR_INVALID_CMD);
        return HITLS_CERT_CTRL_ERR_INVALID_CMD;
    }
    switch (cmd) {
        case CERT_STORE_CTRL_SET_VERIFY_DEPTH:
        case CERT_STORE_CTRL_SET_VERIFY_FLAGS:
        case CERT_STORE_CTRL_SET_HOST_FLAG:
            return SAL_CERT_CtrlVerifyParams(config, store, cmd, &in, NULL);
        default:
            /* Except for the above types, all other types of parameters are pointers */
            return SAL_CERT_CtrlVerifyParams(config, store, cmd, inArg, NULL);
    }
}

int32_t HITLS_CFG_CtrlGetVerifyParams(HITLS_Config *config, HITLS_CERT_Store *store, uint32_t cmd, void *out)
{
    if (config == NULL || out == NULL) {
        return HITLS_NULL_INPUT;
    }
    if (!IsGetVerifyParamCmd(cmd)) {
        BSL_ERR_PUSH_ERROR(HITLS_CERT_CTRL_ERR_INVALID_CMD);
        return HITLS_CERT_CTRL_ERR_INVALID_CMD;
    }

    return SAL_CERT_CtrlVerifyParams(config, store, cmd, NULL, out);
}

int32_t HITLS_CFG_FreeCert(HITLS_Config *config, HITLS_CERT_X509 *cert)
{
    if (config == NULL || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }

    SAL_CERT_X509Free(cert);
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_FreeKey(HITLS_Config *config, HITLS_CERT_Key *key)
{
    if (config == NULL || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }

    SAL_CERT_KeyFree(config->certMgrCtx, key);
    return HITLS_SUCCESS;
}
#if defined(HITLS_TLS_CALLBACK_CERT) || defined(HITLS_TLS_FEATURE_PROVIDER)
#ifdef HITLS_TLS_CONFIG_CERT_VERIFY_LOCATION
/* A drive letter puts a colon into every absolute Windows path, so the directory list is
 * separated by semicolons there. */
#ifdef HITLS_BSL_SAL_WINDOWS
#define VERIFY_DIR_LIST_SEPARATOR ';'
#else
#define VERIFY_DIR_LIST_SEPARATOR ':'
#endif

static int32_t LoadVerifyDirAddPath(HITLS_Config *config, HITLS_CERT_Store *store,
    const char *start, size_t len)
{
    if (start == NULL) {
        return HITLS_CONFIG_INVALID_LENGTH;
    }
    if (len == 0) {
        return HITLS_SUCCESS; /* nothing to add */
    }
    if (len >= MAX_PATH_LEN) {
        return HITLS_CONFIG_INVALID_LENGTH;
    }

    char buf[MAX_PATH_LEN + 1] = {0};
    (void)memcpy(buf, start, len);
    buf[len] = '\0';

    return SAL_CERT_StoreCtrl(config, store, CERT_STORE_CTRL_ADD_CA_PATH, (void *)buf, NULL);
}

int32_t HITLS_CFG_LoadVerifyDir(HITLS_Config *config, const char *path)
{
    if (config == NULL || path == NULL || strlen(path) == 0 || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Store *store = SAL_CERT_GET_CERT_STORE(config->certMgrCtx);

    /* Single path without separator */
    if (strchr(path, VERIFY_DIR_LIST_SEPARATOR) == NULL) {
        return LoadVerifyDirAddPath(config, store, path, strlen(path));
    }

    /* Multiple paths divided by the list separator */
    int32_t ret = HITLS_SUCCESS;
    const char *start = path;
    const char *p = path;

    while (*p != '\0') {
        if (*p == VERIFY_DIR_LIST_SEPARATOR) {
            uint32_t len = (uint32_t)(p - start);
            ret = LoadVerifyDirAddPath(config, store, start, len);
            if (ret != HITLS_SUCCESS) {
                return ret;
            }
            start = p + 1;
        }
        p++;
    }

    /* trailing segment */
    if (start < p) {
        ret = LoadVerifyDirAddPath(config, store, start, (uint32_t)(p - start));
    }

    return ret;
}
#endif /* HITLS_TLS_CONFIG_CERT_VERIFY_LOCATION */
#endif /* HITLS_TLS_CALLBACK_CERT && HITLS_TLS_FEATURE_PROVIDER */
#ifdef HITLS_TLS_CONFIG_CERT_CRL
static int32_t LoadCrlCommon(HITLS_Config *config, const uint8_t *data, uint32_t dataLen,
                             HITLS_ParseType parseType, HITLS_ParseFormat format,
                             uint32_t crlParseFailErr)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    CERT_MgrCtx *mgrCtx = config->certMgrCtx;
    if (mgrCtx == NULL) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_UNREGISTERED_CALLBACK, BINLOG_ID16566, "unregistered callback");
    }

    HITLS_CERT_CRLList *crlList = SAL_CERT_CrlParse(config, data, dataLen, parseType, format);
    if (crlList == NULL) {
        return crlParseFailErr;
    }

    HITLS_CERT_Store *certStore = SAL_CERT_GET_VERIFY_STORE(mgrCtx) == NULL ?
        SAL_CERT_GET_CERT_STORE(mgrCtx) : SAL_CERT_GET_VERIFY_STORE(mgrCtx);
    if (certStore == NULL) {
        SAL_CERT_CrlFree(crlList);
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_CONFIG_NO_CERT, BINLOG_ID16567, "store is null");
    }

    int32_t ret = SAL_CERT_StoreCtrl(config, certStore, CERT_STORE_CTRL_ADD_CRL_LIST, crlList, NULL);
    SAL_CERT_CrlFree(crlList);
    return ret;
}

int32_t HITLS_CFG_LoadCrlFile(HITLS_Config *config, const char *file, HITLS_ParseFormat format)
{
    if (file == NULL || strlen(file) == 0) {
        return HITLS_NULL_INPUT;
    }

    return LoadCrlCommon(config, (const uint8_t *)file, (uint32_t)strlen(file),
                         TLS_PARSE_TYPE_FILE, format, HITLS_CFG_ERR_LOAD_CRL_FILE);
}

int32_t HITLS_CFG_LoadCrlBuffer(HITLS_Config *config, const uint8_t *buf, uint32_t bufLen, HITLS_ParseFormat format)
{
    if (buf == NULL || bufLen == 0) {
        return HITLS_NULL_INPUT;
    }

    return LoadCrlCommon(config, buf, bufLen, TLS_PARSE_TYPE_BUFF, format,
                         HITLS_CFG_ERR_LOAD_CRL_BUFFER);
}

int32_t HITLS_CFG_ClearVerifyCrls(HITLS_Config *config)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    CERT_MgrCtx *mgrCtx = config->certMgrCtx;
    if (mgrCtx == NULL) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_UNREGISTERED_CALLBACK, BINLOG_ID16569, "unregistered callback");
    }

    HITLS_CERT_Store *certStore = SAL_CERT_GET_VERIFY_STORE(mgrCtx) == NULL ?
        SAL_CERT_GET_CERT_STORE(mgrCtx) : SAL_CERT_GET_VERIFY_STORE(mgrCtx);
    if (certStore == NULL) {
        return HITLS_SUCCESS; /* No store, nothing to clear */
    }

    return SAL_CERT_StoreCtrl(config, certStore, CERT_STORE_CTRL_CLEAR_CRL_LIST, NULL, NULL);
}
#endif

static int32_t UseCertificateChainCommon(HITLS_Config *config, HITLS_CERT_Chain *certList)
{
    BslListNode *certNode = BSL_LIST_FirstNode(certList);
    HITLS_CERT_X509 *tempCert = (HITLS_CERT_X509 *)BSL_LIST_GetData(certNode);
    if (tempCert == NULL) {
        return HITLS_CFG_ERR_LOAD_CERT_FILE;
    }

    int32_t ret = HITLS_CFG_SetCertificate(config, tempCert, true);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ret = HITLS_CFG_ClearChainCerts(config);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    certNode = BSL_LIST_GetNextNode(certList, certNode);
    tempCert = (HITLS_CERT_X509 *)BSL_LIST_GetData(certNode);
    if (tempCert != NULL) {
        for (; certNode != NULL; certNode = BSL_LIST_GetNextNode(certList, certNode)) {
            tempCert = (HITLS_CERT_X509 *)BSL_LIST_GetData(certNode);
            ret = HITLS_CFG_AddChainCert(config, tempCert, true);
            if (ret != HITLS_SUCCESS) {
                return ret;
            }
        }
    }

    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_UseCertificateChainBuffer(HITLS_Config *config, const uint8_t *buf,
    uint32_t bufLen, HITLS_ParseFormat format)
{
    if (config == NULL || buf == NULL || bufLen == 0) {
        return HITLS_NULL_INPUT;
    }
    HITLS_CERT_Chain *certList = SAL_CERT_X509ParseBundleFile(config, buf, bufLen, TLS_PARSE_TYPE_BUFF, format);
    if (certList == NULL) {
        return HITLS_CFG_ERR_LOAD_CERT_BUFFER;
    }

    int32_t ret = UseCertificateChainCommon(config, certList);

    SAL_CERT_ChainFree(certList);
    return ret;
}

#ifdef HITLS_TLS_CONFIG_CERT_VERIFY_LOCATION
static int32_t LoadVerifyCommon(HITLS_Config *config, HITLS_CERT_Chain *certList)
{
    if (config == NULL || certList == NULL || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }

    int32_t ret = HITLS_SUCCESS;
    HITLS_CERT_X509 *tempCert = NULL;
    HITLS_CERT_Store *store = SAL_CERT_GET_CERT_STORE(config->certMgrCtx);
    if (store == NULL) {
        return HITLS_NULL_INPUT;
    }

    for (BslListNode *verifyNode = BSL_LIST_FirstNode(certList); verifyNode != NULL;
        verifyNode = BSL_LIST_GetNextNode(certList, verifyNode)) {
        tempCert = (HITLS_CERT_X509 *)BSL_LIST_GetData(verifyNode);
        HITLS_CERT_X509 *certRef = SAL_CERT_X509Ref(config->certMgrCtx, tempCert);
        ret = SAL_CERT_StoreCtrl(config, store, CERT_STORE_CTRL_ADD_CERT_LIST, certRef, NULL);
        if (ret != HITLS_SUCCESS) {
            SAL_CERT_X509Free(certRef);
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    }

    return ret;
}

int32_t HITLS_CFG_LoadVerifyBuffer(HITLS_Config *config, const uint8_t *buf,
    uint32_t bufLen, HITLS_ParseFormat format)
{
    if (config == NULL || buf == NULL || bufLen == 0 || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Chain *certList = SAL_CERT_X509ParseBundleFile(config, buf, bufLen, TLS_PARSE_TYPE_BUFF, format);
    if (certList == NULL) {
        return HITLS_CFG_ERR_LOAD_CERT_BUFFER;
    }

    int32_t ret = LoadVerifyCommon(config, certList);

    SAL_CERT_ChainFree(certList);
    return ret;
}
#endif /* HITLS_TLS_CONFIG_CERT_VERIFY_LOCATION */

#ifdef HITLS_TLS_CONFIG_CERT_LOAD_FILE
int32_t HITLS_CFG_UseCertificateChainFile(HITLS_Config *config, const char *file)
{
    if (config == NULL || file == NULL) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Chain *certList = SAL_CERT_X509ParseBundleFile(config,
        (const uint8_t *)file, (uint32_t)strlen(file), TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_PEM);
    if (certList == NULL) {
        return HITLS_CFG_ERR_LOAD_CERT_FILE;
    }

    int32_t ret = UseCertificateChainCommon(config, certList);

    SAL_CERT_ChainFree(certList);
    return ret;
}
#ifdef HITLS_TLS_CONFIG_CERT_VERIFY_LOCATION
int32_t HITLS_CFG_LoadVerifyFile(HITLS_Config *config, const char *file)
{
    if (config == NULL || file == NULL || strlen(file) == 0 || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Chain *certList = SAL_CERT_X509ParseBundleFile(config,
        (const uint8_t *)file, (uint32_t)strlen(file), TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_PEM);
    if (certList == NULL) {
        return HITLS_CFG_ERR_LOAD_CERT_FILE;
    }

    int32_t ret = LoadVerifyCommon(config, certList);

    SAL_CERT_ChainFree(certList);
    return ret;
}
#endif /* HITLS_TLS_CONFIG_CERT_VERIFY_LOCATION */
#endif /* HITLS_TLS_CONFIG_CERT_LOAD_FILE */

int32_t HITLS_CFG_LoadDefaultCAPath(HITLS_Config *config)
{
    if (config == NULL || config->certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Store *store = SAL_CERT_GET_CERT_STORE_EX(config->certMgrCtx);
    if (store == NULL) {
        return HITLS_CONFIG_NO_CERT;
    }

    return SAL_CERT_StoreCtrl(config, store, CERT_STORE_CTRL_SET_DEFAULT_PATH, NULL, NULL);
}

#ifdef HITLS_TLS_CONFIG_CERT
int32_t HITLS_CFG_SetMaxCertList(HITLS_Config *config, uint32_t maxSize)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->maxCertList = maxSize;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetMaxCertList(const HITLS_Config *config, uint32_t *maxSize)
{
    if (config == NULL || maxSize == NULL) {
        return HITLS_NULL_INPUT;
    }

    *maxSize = config->maxCertList;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_CONFIG_CERT */

#if defined(HITLS_TLS_CONNECTION_INFO_NEGOTIATION) && defined(HITLS_TLS_FEATURE_SESSION)
int32_t HITLS_CFG_SetKeepPeerCertificate(HITLS_Config *config, bool isKeepPeerCert)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    config->isKeepPeerCert = isKeepPeerCert;
    return HITLS_SUCCESS;
}
#endif
