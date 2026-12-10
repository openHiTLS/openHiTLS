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

#include <string.h>
#include <unistd.h>
#include <stdbool.h>
#include <stdio.h>
#include "hitls_build.h"
#include "crypt_eal_pkey.h"
#include "hlt_type.h"
#include "hitls_cert_type.h"
#include "hitls_cert.h"
#include "hitls_type.h"
#include "hitls_cert_reg.h"
#include "hitls_config.h"
#include "hitls_cert_init.h"
#include "bsl_sal.h"
#include "bsl_log.h"
#include "bsl_err.h"
#include "logger.h"
#include "tls_config.h"
#include "tls.h"
#include "bsl_list.h"
#include "hitls_x509_adapt.h"
#include "hitls_pki_x509.h"
#include "cert_method.h"

#define SUCCESS 0
/* Avoid the Windows ERROR macro, which equals SUCCESS. */
#define CERT_CB_ERROR (-1)
#define SINGLE_CERT_LEN (512)
#define CERT_FILE_LEN (4 * 1024)
#define PEM_BEGIN_PREFIX "-----BEGIN"

static bool IsPemFile(const char *file)
{
    char buf[sizeof(PEM_BEGIN_PREFIX) - 1] = {0};
    FILE *fp = fopen(file, "rb");
    if (fp == NULL) {
        return false;
    }
    size_t readLen = fread(buf, 1, sizeof(buf), fp);
    (void)fclose(fp);
    return readLen == sizeof(buf) && memcmp(buf, PEM_BEGIN_PREFIX, sizeof(buf)) == 0;
}

#ifdef HITLS_TLS_FEATURE_PROVIDER
static const char *GetProviderParseFormat(const char *file)
{
    return IsPemFile(file) ? "PEM" : "ASN1";
}

#else
static HITLS_ParseFormat GetParseFormat(const char *file)
{
    return IsPemFile(file) ? TLS_PARSE_FORMAT_PEM : TLS_PARSE_FORMAT_ASN1;
}

#endif

int32_t RegCertCallback(CertCallbackType type)
{
    switch (type) {
        case CERT_CALLBACK_DEFAULT:
#ifndef HITLS_TLS_FEATURE_PROVIDER
            HITLS_CertMethodInit();
#endif
            break;
        default:
            return CERT_CB_ERROR;
    }
    return SUCCESS;
}

void BinLogFixLenFunc(uint32_t logId, uint32_t logLevel, uint32_t logType,
    void *format, void *para1, void *para2, void *para3, void *para4)
{
    (void)logLevel;
    (void)logType;
    printf("logId:%u\t", logId);
    printf(format, para1, para2, para3, para4);
    printf("\n");
    return;
}

void BinLogVarLenFunc(uint32_t logId, uint32_t logLevel, uint32_t logType, void *format, void *para)
{
    (void)logLevel;
    (void)logType;
    printf("logId:%u\t", logId);
    printf(format, para);
    printf("\n");
    return;
}

void RegDefaultMemCallback(void)
{
    BSL_SAL_CallBack_Ctrl(BSL_SAL_MEM_MALLOC, malloc);
    BSL_SAL_CallBack_Ctrl(BSL_SAL_MEM_FREE, free);
    BSL_ERR_Init();
    BSL_LOG_SetBinLogLevel(BSL_LOG_LEVEL_DEBUG);
#ifdef TLS_DEBUG
    BSL_LOG_BinLogFuncs logFunc = { BinLogFixLenFunc, BinLogVarLenFunc };
    BSL_LOG_RegBinLogFunc(&logFunc);
#endif
    LOG_DEBUG("HiTLS RegDefaultMemCallback");
    return;
}

int32_t RegMemCallback(MemCallbackType type)
{
    switch (type) {
        case MEM_CALLBACK_DEFAULT : RegDefaultMemCallback(); break;
        default:
            return CERT_CB_ERROR;
    }
    return SUCCESS;
}

HITLS_CERT_X509 *HiTLS_X509_LoadCertFile(HITLS_Config *tlsCfg, const char *file)
{
#ifdef HITLS_TLS_FEATURE_PROVIDER
    HITLS_Lib_Ctx *libCtx = LIBCTX_FROM_CONFIG(tlsCfg);
    const char *attrName = ATTRIBUTE_FROM_CONFIG(tlsCfg);
    return HITLS_CERT_ProviderCertParse(libCtx, attrName, (const uint8_t *)file, strlen(file) + 1,
        TLS_PARSE_TYPE_FILE, GetProviderParseFormat(file));
#else
    return HITLS_X509_Adapt_CertParse(tlsCfg, (const uint8_t *)file, strlen(file) + 1, TLS_PARSE_TYPE_FILE,
        GetParseFormat(file));
#endif
}

void *HiTLS_X509_LoadCertListToStore(HITLS_Config *tlsCfg, const char *fileList)
{
    int32_t ret;
    char certList[MAX_CERT_LEN] = {0};
    char certPath[SINGLE_CERT_LEN] = {0};

    if (strlen(fileList) >= MAX_CERT_LEN) {
        LOG_ERROR("memcpy Error");
        return NULL;
    }
    memcpy(certList, fileList, strlen(fileList) + 1);

    void *store = SAL_CERT_StoreNew(tlsCfg->certMgrCtx);
    if(store == NULL){
        LOG_ERROR("SAL_CERT_StoreNew Error");
        return NULL;
    }

    char *rest = NULL;
    char *token = strtok_r(certList, ":", &rest);
    do {
        memset(certPath, 0, SINGLE_CERT_LEN);
        ret = snprintf(certPath, SINGLE_CERT_LEN, "%s%s", DEFAULT_CERT_PATH, token);
        if (ret < 0 || ret >= SINGLE_CERT_LEN) {
            LOG_ERROR("sprintf Error");
            HITLS_X509_StoreCtxFree(store);
            return NULL;
        }
        LOG_DEBUG("Load Cert Path is %s", certPath);

        HITLS_CERT_X509 *cert = HiTLS_X509_LoadCertFile(tlsCfg, certPath);
        if (cert == NULL) {
            HITLS_X509_StoreCtxFree(store);
            return NULL;
        }
        ret = HITLS_X509_Adapt_StoreCtrl(tlsCfg, store, CERT_STORE_CTRL_ADD_CERT_LIST, cert, NULL);
        if (ret != SUCCESS) {
            LOG_ERROR("X509_STORE_add_cert Error: path = %s.", certPath);
            HITLS_X509_StoreCtxFree(store);
            return NULL;
        }
        token = strtok_r(NULL, ":", &rest);
    } while (token != NULL);

    return store;
}

int32_t HITLS_X509_LoadEECertList(HITLS_Config *tlsCfg, const char *eeFileList, bool isEnc)
{
    int32_t ret;
    HITLS_CERT_X509 *cert = NULL;
    char certList[MAX_CERT_LEN] = {0};
    char certPath[SINGLE_CERT_LEN] = {0};

    if (strlen(eeFileList) >= MAX_CERT_LEN) {
        LOG_ERROR("memcpy Error");
        return CERT_CB_ERROR;
    }
    memcpy(certList, eeFileList, strlen(eeFileList) + 1);

    char *rest = NULL;
    char *token = strtok_r(certList, ":", &rest);
    do {
        memset(certPath, 0, SINGLE_CERT_LEN);
        ret = snprintf(certPath, SINGLE_CERT_LEN, "%s%s", DEFAULT_CERT_PATH, token);
        if (ret < 0 || ret >= SINGLE_CERT_LEN) {
            LOG_ERROR("sprintf Error");
            return CERT_CB_ERROR;
        }
        LOG_DEBUG("Load Cert Path is %s", certPath);

        cert = HiTLS_X509_LoadCertFile(tlsCfg, certPath);
        if (cert == NULL) {
            LOG_ERROR("LoadCert Error: path = %s", certPath);
            return CERT_CB_ERROR;
        }
        if (isEnc == true) {
#ifdef HITLS_TLS_PROTO_TLCP11
            ret = HITLS_CFG_SetTlcpCertificate(tlsCfg, cert, 0, isEnc);
#else
            HITLS_X509_Adapt_CertFree(cert);
            return CERT_CB_ERROR;
#endif
        } else {
            ret = HITLS_CFG_SetCertificate(tlsCfg, cert, 0);
        }
        if (ret != SUCCESS) {
            LOG_ERROR("HITLS_CFG_SetCertificate Error: path = %s.", certPath);
            HITLS_X509_Adapt_CertFree(cert);
            return CERT_CB_ERROR;
        }
        token = strtok_r(NULL, ":", &rest);
    } while (token != NULL);
    return SUCCESS;
}

int32_t HITLS_X509_LoadPrivateKeyList(HITLS_Config *tlsCfg, const char *keyFileList, bool isEnc)
{
    int32_t ret;
    HITLS_CERT_Key *key = NULL;
    char fileList[MAX_CERT_LEN] = {0};
    char filePath[SINGLE_CERT_LEN] = {0};

    if (strlen(keyFileList) >= MAX_CERT_LEN) {
        LOG_ERROR("memcpy Error");
        return CERT_CB_ERROR;
    }
    memcpy(fileList, keyFileList, strlen(keyFileList) + 1);

    char *rest = NULL;
    char *token = strtok_r(fileList, ":", &rest);
    do {
        memset(filePath, 0, SINGLE_CERT_LEN);
        ret = snprintf(filePath, SINGLE_CERT_LEN, "%s%s", DEFAULT_CERT_PATH, token);
        if (ret < 0 || ret >= SINGLE_CERT_LEN) {
            LOG_ERROR("sprintf Error");
            return CERT_CB_ERROR;
        }
        LOG_DEBUG("Load Cert Path is %s", filePath);

#ifdef HITLS_TLS_FEATURE_PROVIDER
        key = HITLS_X509_Adapt_ProviderKeyParse(tlsCfg, (const uint8_t *)filePath, strlen(filePath),
            TLS_PARSE_TYPE_FILE, GetProviderParseFormat(filePath), NULL);
#else
        key = HITLS_X509_Adapt_KeyParse(tlsCfg, (const uint8_t *)filePath, strlen(filePath),
            TLS_PARSE_TYPE_FILE, GetParseFormat(filePath));
#endif
        if (key == NULL) {
            LOG_ERROR("LoadCert Error: path = %s.", filePath);
            return CERT_CB_ERROR;
        }
        if (isEnc == true) {
#ifdef HITLS_TLS_PROTO_TLCP11
            ret = HITLS_CFG_SetTlcpPrivateKey(tlsCfg, key, 0, isEnc);
#else
            CRYPT_EAL_PkeyFreeCtx(key);
            return CERT_CB_ERROR;
#endif
        } else {
            ret = HITLS_CFG_SetPrivateKey(tlsCfg, key, 0);
        }
        if (ret != SUCCESS) {
            LOG_ERROR("HITLS_CFG_SetPrivateKey Error: path = %s.", filePath);
            CRYPT_EAL_PkeyFreeCtx(key);
            return CERT_CB_ERROR;
        }
        token = strtok_r(NULL, ":", &rest);
    } while (token != NULL);
    return SUCCESS;
}

void FRAME_HITLS_X509_FreeCert(HITLS_CERT_Store *caStore, HITLS_CERT_Store *chainStore)
{
    if (caStore != NULL) {
        HITLS_X509_StoreCtxFree(caStore);
    }
    if (chainStore != NULL) {
        HITLS_X509_StoreCtxFree(chainStore);
    }
    return;
}

int32_t HiTLS_X509_LoadCertAndKey(HITLS_Config *tlsCfg, const char *caFile, const char *chainFile,
    const char *eeFile, const char *signFile, const char *privateKeyFile, const char *signPrivateKeyFile)
{
    int32_t ret;
    if ((caFile != NULL) && (strncmp(caFile, "NULL", strlen(caFile)) != 0)) {
        HITLS_CERT_Store *caStore = HiTLS_X509_LoadCertListToStore(tlsCfg, caFile);
        if (caStore == NULL) {
            return CERT_CB_ERROR;
        }
        ret = HITLS_CFG_SetCertStore(tlsCfg, caStore, 0);
        if (ret != SUCCESS) {
            HITLS_X509_StoreCtxFree(caStore);
            return ret;
        }
    }

    if ((chainFile != NULL) && (strncmp(chainFile, "NULL", strlen(chainFile)) != 0)) {
        HITLS_CERT_Store *chainStore = HiTLS_X509_LoadCertListToStore(tlsCfg, chainFile);
        if (chainStore == NULL) {
            return CERT_CB_ERROR;
        }
        ret = HITLS_CFG_SetChainStore(tlsCfg, chainStore, 0);
        if (ret != SUCCESS) {
            HITLS_X509_StoreCtxFree(chainStore);
            return ret;
        }
    }

    bool hasTlcpSignCert = ((signFile != NULL) && (strncmp(signFile, "NULL", strlen(signFile)) != 0));
    if (hasTlcpSignCert) {
        ret = HITLS_X509_LoadEECertList(tlsCfg, signFile, false);
        if (ret != SUCCESS) {
            return ret;
        }
    }

    if ((eeFile != NULL) && (strncmp(eeFile, "NULL", strlen(eeFile)) != 0)) {
        ret = HITLS_X509_LoadEECertList(tlsCfg, eeFile, hasTlcpSignCert);
        if (ret != SUCCESS) {
            return ret;
        }
    }

    if ((signPrivateKeyFile != NULL) && (strncmp(signPrivateKeyFile, "NULL", strlen(signPrivateKeyFile)) != 0)) {
        ret = HITLS_X509_LoadPrivateKeyList(tlsCfg, signPrivateKeyFile, false);
        if (ret != SUCCESS) {
            return ret;
        }
        if ((privateKeyFile != NULL) && (strncmp(privateKeyFile, "NULL", strlen(privateKeyFile)) != 0)) {
            ret = HITLS_X509_LoadPrivateKeyList(tlsCfg, privateKeyFile, true);
            if (ret != SUCCESS) {
                return ret;
            }
        }
    } else {
        if ((privateKeyFile != NULL) && (strncmp(privateKeyFile, "NULL", strlen(privateKeyFile)) != 0)) {
            ret = HITLS_X509_LoadPrivateKeyList(tlsCfg, privateKeyFile, false);
            if (ret != SUCCESS) {
                return ret;
            }
        }
    }
    return SUCCESS;
}
