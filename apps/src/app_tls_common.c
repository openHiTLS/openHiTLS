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

#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <errno.h>
#include <fcntl.h>
#include "app_errno.h"
#include "app_print.h"
#include "app_utils.h"
#include "app_provider.h"
#include "app_keymgmt.h"
#include "bsl_list.h"
#include "hitls_config.h"
#include "hitls_cert.h"
#include "hitls_pki_cert.h"
#ifdef HITLS_TLS_MTC
#include "bsl_asn1.h"
#include "bsl_bytes.h"
#include "bsl_der_internal.h"
#include "bsl_err_internal.h"
#include "bsl_obj.h"
#include "hitls_pki_errno.h"
#include "hitls_pki_mtc.h"
#ifdef HITLS_PKI_X509_VFY
#include "hitls_x509_verify.h"
#endif
#endif
#include "hitls_type.h"
#include "tls_config.h"
#ifdef HITLS_TLS_MTC
#ifdef MAX_DIGEST_SIZE
#undef MAX_DIGEST_SIZE
#endif
#include "tls.h"
#endif
#ifdef HITLS_TLS_FEATURE_SECURITY
#include "hitls_security.h"
#endif
#include "cipher_suite.h"
#include "hitls_session.h"
#include "hitls_cert_type.h"
#include "crypt_eal_pkey.h"
#include "crypt_errno.h"
#include "bsl_bytes.h"
#include "bsl_params.h"
#include "bsl_sal.h"
#include "bsl_err.h"
#include "sal_file.h"
#include "crypt_params_key.h"
#include "crypt_eal_codecs.h"
#include "app_tls_common.h"

#define HEARTBEAT_STR "heartbeat"

static CRYPT_EAL_PkeyCtx *LoadTlcpKeyFromFile(APP_CertConfig *certConfig, bool isSignKey);

APP_ProtocolType ParseProtocolType(const char *protocolStr)
{
    if (protocolStr == NULL) {
        return APP_PROTOCOL_TLS;  // Default to TLS protocol
    }

    if (strcmp(protocolStr, "tls") == 0) {
        return APP_PROTOCOL_TLS;
    } else if (strcmp(protocolStr, "tls1_2") == 0) {
        return APP_PROTOCOL_TLS12;
    } else if (strcmp(protocolStr, "tls1_3") == 0) {
        return APP_PROTOCOL_TLS13;
    } else if (strcmp(protocolStr, "tlcp") == 0) {
        return APP_PROTOCOL_TLCP;
    } else if (strcmp(protocolStr, "dtlcp") == 0) {
        return APP_PROTOCOL_DTLCP;
    }

    return APP_PROTOCOL_TLS; /* Default fallback */
}

HITLS_Config *CreateProtocolConfig(APP_ProtocolType protocol, AppProvider *provider)
{
    HITLS_Config *config = NULL;

    switch (protocol) {
        case APP_PROTOCOL_TLS:
            config = HITLS_CFG_ProviderNewTLSConfig(APP_GetCurrent_LibCtx(), provider->providerAttr);
            break;
        case APP_PROTOCOL_TLS12:
            config = HITLS_CFG_ProviderNewTLS12Config(APP_GetCurrent_LibCtx(), provider->providerAttr);
            break;
        case APP_PROTOCOL_TLS13:
            config = HITLS_CFG_ProviderNewTLS13Config(APP_GetCurrent_LibCtx(), provider->providerAttr);
            break;
        case APP_PROTOCOL_TLCP:
            config = HITLS_CFG_ProviderNewTLCPConfig(APP_GetCurrent_LibCtx(), provider->providerAttr);
            break;
        case APP_PROTOCOL_DTLCP:
            config = HITLS_CFG_ProviderNewDTLCPConfig(APP_GetCurrent_LibCtx(), provider->providerAttr);
            break;
        default:
            AppPrintError("Unsupported protocol type: %d\n", protocol);
            return NULL;
    }

    if (config == NULL) {
        AppPrintError("Failed to create protocol configuration\n");
        return NULL;
    }
    if (protocol == APP_PROTOCOL_TLS) {
        int32_t ret = HITLS_CFG_SetVersionForbid(config, TLCP_VERSION_BITS);
        if (ret != HITLS_SUCCESS) {
            HITLS_CFG_FreeConfig(config);
            AppPrintError("Failed to disable TLCP for TLS protocol, errCode: 0x%x.\n", ret);
            return NULL;
        }
    }
#ifdef HITLS_APP_SM_MODE
    int32_t ret = HITLS_CFG_SetSessionTicketSupport(config, false);
    if (ret != HITLS_SUCCESS) {
        HITLS_CFG_FreeConfig(config);
        AppPrintError("Failed to set session ticket support, errCode: 0x%x.\n", ret);
        return NULL;
    }
#endif
    return config;
}

int ConfigureCipherSuites(HITLS_Config *config, const char *cipherStr, APP_ProtocolType protocol)
{
    if (config == NULL || cipherStr == NULL) {
        return HITLS_APP_INVALID_ARG;
    }

    int32_t ret;
    uint32_t protocolVersion = 0;
    bool needVersionCheck = false;

    if (protocol == APP_PROTOCOL_TLS12) {
        protocolVersion = HITLS_VERSION_TLS12;
        needVersionCheck = true;
    } else if (protocol == APP_PROTOCOL_TLS13) {
        protocolVersion = HITLS_VERSION_TLS13;
        needVersionCheck = true;
    } else if (protocol == APP_PROTOCOL_DTLCP || protocol == APP_PROTOCOL_TLCP) {
        protocolVersion = HITLS_VERSION_TLCP_DTLCP11;
        needVersionCheck = true;
    }

    // Support multiple cipher suites separated by colon
    // Example: "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"
    char *cipherStrCopy = BSL_SAL_Malloc(strlen(cipherStr) + 1);
    if (cipherStrCopy == NULL) {
        AppPrintError("Failed to allocate memory for cipher string\n");
        return HITLS_APP_MEM_ALLOC_FAIL;
    }
    strcpy(cipherStrCopy, cipherStr);

    // Count number of cipher suites (based on colon count)
    uint32_t cipherCount = 1;
    for (const char *p = cipherStr; *p != '\0'; p++) {
        if (*p == ':') {
            cipherCount++;
        }
    }

    // Allocate cipher suite array
    uint16_t *cipherSuites = BSL_SAL_Malloc(sizeof(uint16_t) * cipherCount);
    if (cipherSuites == NULL) {
        BSL_SAL_Free(cipherStrCopy);
        AppPrintError("Failed to allocate memory for cipher suites\n");
        return HITLS_APP_MEM_ALLOC_FAIL;
    }

    // Parse each cipher suite
    uint32_t index = 0;
    char *nextTmp = NULL;
    char *token = strtok_r(cipherStrCopy, ":", &nextTmp);
    while (token != NULL && index < cipherCount) {
        char *stdName = NULL;
        const char *lookupName = token;
        if (strncmp(token, "HITLS_", strlen("HITLS_")) == 0) {
            size_t stdNameLen = strlen("TLS_") + strlen(token + strlen("HITLS_")) + 1;
            stdName = BSL_SAL_Malloc(stdNameLen);
            if (stdName == NULL) {
                BSL_SAL_Free(cipherStrCopy);
                BSL_SAL_Free(cipherSuites);
                return HITLS_APP_MEM_ALLOC_FAIL;
            }
            (void)snprintf(stdName, stdNameLen, "TLS_%s", token + strlen("HITLS_"));
            lookupName = stdName;
        }
        const HITLS_Cipher *cipher = HITLS_CFG_GetCipherSuiteByStdName((const uint8_t *)lookupName);
        BSL_SAL_Free(stdName);
        if (cipher == NULL) {
            AppPrintError("Invalid cipher suite: %s\n", token);
            BSL_SAL_Free(cipherStrCopy);
            BSL_SAL_Free(cipherSuites);
            return HITLS_APP_ERR_SET_CIPHER;
        }

        // Check that explicitly selected protocol versions support the cipher suite.
        if (needVersionCheck) {
            if (protocolVersion < cipher->minVersion || protocolVersion > cipher->maxVersion) {
                AppPrintError("Protocol (%d) not in cipher suite version range [%d, %d]!\n",
                    protocolVersion, cipher->minVersion, cipher->maxVersion);
                BSL_SAL_Free(cipherStrCopy);
                BSL_SAL_Free(cipherSuites);
                return HITLS_APP_ERR_SET_CIPHER;
            }
        }

        ret = HITLS_CFG_GetCipherSuite(cipher, &cipherSuites[index]);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("Failed to get cipher suite for %s: 0x%x\n", token, ret);
            BSL_SAL_Free(cipherStrCopy);
            BSL_SAL_Free(cipherSuites);
            return HITLS_APP_ERR_SET_CIPHER;
        }

        index++;
        token = strtok_r(NULL, ":", &nextTmp);
    }

    // Set cipher suite array
    ret = HITLS_CFG_SetCipherSuites(config, cipherSuites, index);
    BSL_SAL_Free(cipherStrCopy);
    BSL_SAL_Free(cipherSuites);
    if (ret != HITLS_SUCCESS) {
        AppPrintError("Failed to set cipher suites: 0x%x\n", ret);
        return HITLS_APP_ERR_SET_CIPHER;
    }
    return HITLS_APP_SUCCESS;
}

typedef struct {
    const char *name;
    BSL_ParseFormat format;
} FormatMapEntry;

static const FormatMapEntry FORMAT_MAP[] = {
    {"ASN1", BSL_FORMAT_ASN1},
    {"PEM", BSL_FORMAT_PEM},
};

const char *GetFormatName(BSL_ParseFormat format)
{
    for (size_t i = 0; i < sizeof(FORMAT_MAP)/sizeof(FORMAT_MAP[0]); ++i) {
        if (FORMAT_MAP[i].format == format) {
            return FORMAT_MAP[i].name;
        }
    }
    return NULL;
}

HITLS_X509_Cert *LoadCertFromFile(const char *certFile, BSL_ParseFormat format, AppProvider *provider)
{
    if (certFile == NULL) {
        return NULL;
    }
    const char *formatName = GetFormatName(format);
    uint8_t *data = NULL;
    uint32_t dataLen = 0;
    HITLS_X509_Cert *cert = NULL;
    int32_t ret = BSL_SAL_ReadFile(certFile, &data, &dataLen);
    if (ret != BSL_SUCCESS) {
        return NULL;
    }
    BSL_Buffer encode = {data, dataLen};
    ret = HITLS_X509_ProviderCertParseBuff(APP_GetCurrent_LibCtx(), provider->providerAttr, formatName, &encode, &cert);
    if (ret != HITLS_SUCCESS) {
        BSL_SAL_Free(data);
        AppPrintError("Failed to load certificate from %s: 0x%x\n", certFile, ret);
        return NULL;
    }
    BSL_SAL_Free(data);
    return cert;
}

#ifdef HITLS_APP_SM_MODE
static int32_t GetPkeyCtxFromUuid(AppProvider *provider, HITLS_APP_SM_Param *smParam, char *uuid,
    CRYPT_EAL_PkeyCtx **ctx)
{
    HITLS_APP_KeyInfo keyInfo = {0};
    HITLS_APP_SM_Param param = {0};
    memcpy(&param, smParam, sizeof(HITLS_APP_SM_Param));
    param.uuid = uuid;
    int32_t ret = HITLS_APP_FindKey(provider, &param, CRYPT_PKEY_SM2, &keyInfo);
    if (ret != HITLS_APP_SUCCESS) {
        AppPrintError("Failed to find key, errCode: 0x%x\n", ret);
        return ret;
    }
    *ctx = keyInfo.pkeyCtx;
    return HITLS_APP_SUCCESS;
}
#endif

#ifdef HITLS_APP_SM_MODE
static int32_t ReadEncKeyCipher(const char *cipherFile, uint8_t **cipher, uint32_t *cipherLen)
{
    int32_t ret = BSL_SAL_ReadFile(cipherFile, cipher, cipherLen);
    if (ret != BSL_SUCCESS) {
        AppPrintError("Failed to read encrypted private key from %s\n", cipherFile);
    }
    return ret;
}

static int32_t DecryptEncKeyWithSign(CRYPT_EAL_PkeyCtx *signKey, const uint8_t *cipher, uint32_t cipherLen,
    uint8_t **plain, uint32_t *plainLen)
{
    uint8_t *buf = BSL_SAL_Malloc(cipherLen);
    if (buf == NULL) {
        AppPrintError("Failed to allocate memory for decrypted private key\n");
        return HITLS_APP_MEM_ALLOC_FAIL;
    }
    uint32_t outLen = cipherLen;
    int32_t ret = CRYPT_EAL_PkeyDecrypt(signKey, cipher, cipherLen, buf, &outLen);
    if (ret != CRYPT_SUCCESS) {
        AppPrintError("Failed to decrypt encrypted private key: 0x%x\n", ret);
        BSL_SAL_ClearFree(buf, cipherLen);
        return ret;
    }
    *plain = buf;
    *plainLen = outLen;
    return CRYPT_SUCCESS;
}

static CRYPT_EAL_PkeyCtx *CreateSm2PkeyFromPrv(AppProvider *provider, uint8_t *plain, uint32_t plainLen)
{
    CRYPT_EAL_PkeyCtx *encKey = CRYPT_EAL_ProviderPkeyNewCtx(APP_GetCurrent_LibCtx(), CRYPT_PKEY_SM2, 0,
        provider->providerAttr);
    if (encKey == NULL) {
        AppPrintError("Failed to create pkey context for decrypted private key\n");
        return NULL;
    }
    BSL_Param prvParam[] = {{0}, BSL_PARAM_END};
    (void)BSL_PARAM_InitValue(&prvParam[0], CRYPT_PARAM_EC_PRVKEY, BSL_PARAM_TYPE_OCTETS,
        (void *)plain, plainLen);
    int32_t ret = CRYPT_EAL_PkeySetPrvEx(encKey, prvParam);
    if (ret != CRYPT_SUCCESS) {
        AppPrintError("Failed to set decrypted private key: 0x%x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(encKey);
        return NULL;
    }
    return encKey;
}

static CRYPT_EAL_PkeyCtx *LoadEncKeyBySignKey(APP_CertConfig *certConfig)
{
    AppProvider *provider = certConfig->provider;
    const char *cipherFile = certConfig->tlcpEncKey;
    CRYPT_EAL_PkeyCtx *signKey = NULL;
    CRYPT_EAL_PkeyCtx *encKey = NULL;
    uint8_t *cipher = NULL;
    uint8_t *plain = NULL;
    uint32_t cipherLen = 0;
    uint32_t plainLen = 0;

    if (ReadEncKeyCipher(cipherFile, &cipher, &cipherLen) != BSL_SUCCESS) {
        return NULL;
    }
    signKey = LoadTlcpKeyFromFile(certConfig, true);
    if (signKey == NULL) {
        AppPrintError("Failed to load TLCP signature private key for decrypt\n");
        goto ERR;
    }
    if (DecryptEncKeyWithSign(signKey, cipher, cipherLen, &plain, &plainLen) != CRYPT_SUCCESS) {
        goto ERR;
    }
    encKey = CreateSm2PkeyFromPrv(provider, plain, plainLen);
    if (encKey == NULL) {
        goto ERR;
    }
    CRYPT_EAL_PkeyFreeCtx(signKey);
    BSL_SAL_Free(cipher);
    BSL_SAL_ClearFree(plain, cipherLen);
    return encKey;

ERR:
    if (encKey != NULL) {
        CRYPT_EAL_PkeyFreeCtx(encKey);
    }
    if (signKey != NULL) {
        CRYPT_EAL_PkeyFreeCtx(signKey);
    }
    if (cipher != NULL) {
        BSL_SAL_Free(cipher);
    }
    if (plain != NULL) {
        BSL_SAL_ClearFree(plain, cipherLen);
    }
    return NULL;
}
#endif

static CRYPT_EAL_PkeyCtx *LoadKeyFileWithProvider(const char *keyFile, BSL_ParseFormat format,
    const char *password, AppProvider *provider)
{
    if (keyFile == NULL) {
        return NULL;
    }

    char *pass = NULL;
    if (password != NULL) {
        size_t len = strlen(password) + 1;
        pass = BSL_SAL_Malloc(len);
        if (pass != NULL) {
            strcpy(pass, password);
        }
    }

    CRYPT_EAL_PkeyCtx *pkey = HITLS_APP_ProviderLoadPrvKey(APP_GetCurrent_LibCtx(), provider->providerAttr,
        keyFile, format, &pass);
    if (pkey == NULL) {
        AppPrintError("Failed to load private key from %s\n", keyFile);
    }

    if (pass != NULL) {
        BSL_SAL_ClearFree(pass, strlen(pass));
    }
    return pkey;
}

static CRYPT_EAL_PkeyCtx *LoadTlcpKeyFromFile(APP_CertConfig *certConfig, bool isSignKey)
{
    char *keyFile = isSignKey ? certConfig->tlcpSignKey : certConfig->tlcpEncKey;
    BSL_ParseFormat format = certConfig->keyFormat;
    const char *password = certConfig->keyPass;
    AppProvider *provider = certConfig->provider;

    if (keyFile == NULL) {
        return NULL;
    }

#ifdef HITLS_APP_SM_MODE
    CRYPT_EAL_PkeyCtx *pkey = NULL;
    if (isSignKey && certConfig->smParam->smTag == 1) {
        int32_t ret = GetPkeyCtxFromUuid(provider, certConfig->smParam, keyFile, &pkey);
        if (ret == HITLS_APP_SUCCESS) {
            return pkey;
        }
    }
    if (!isSignKey && certConfig->smParam->smTag == 1) {
        pkey = LoadEncKeyBySignKey(certConfig);
        if (pkey != NULL) {
            return pkey;
        }
    }
#endif

    return LoadKeyFileWithProvider(keyFile, format, password, provider);
}

int ConfCertVerification(HITLS_Config *config, APP_CertConfig *certConfig,
    bool verifyPeer, int verifyDepth)
{
    if (config == NULL) {
        return HITLS_APP_INVALID_ARG;
    }

    int ret = HITLS_SUCCESS;
    bool hasLoadedCA = false;

    /* Load CA certificates */
    if (certConfig && certConfig->caFile) {
        HITLS_X509_Cert *ca_cert = LoadCertFromFile(certConfig->caFile, certConfig->certFormat, certConfig->provider);
        if (ca_cert == NULL) {
            AppPrintError("Failed to load CA certificate from %s\n", certConfig->caFile);
            return HITLS_APP_ERR_LOAD_CA;
        }

        ret = HITLS_CFG_AddCertToStore(config, ca_cert, TLS_CERT_STORE_TYPE_DEFAULT, true);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("Failed to add CA certificate to store: 0x%x\n", ret);
            HITLS_X509_CertFree(ca_cert);
            return HITLS_APP_ERR_LOAD_CA;
        }
        HITLS_X509_CertFree(ca_cert);
        hasLoadedCA = true;
    }

    if (certConfig && certConfig->caChain) {
        HITLS_X509_List *certlist = NULL;
        ret = HITLS_X509_CertParseBundleFile(certConfig->certFormat, certConfig->caChain, &certlist);
        if (ret != BSL_SUCCESS) {
            AppPrintError("Failed to parse certificate <%s>, errCode = %d.\n", certConfig->caChain, ret);
            return HITLS_APP_X509_FAIL;
        }
        for (BslListNode *node = BSL_LIST_FirstNode(certlist); node != NULL;
            node = BSL_LIST_GetNextNode(certlist, node)) {
            HITLS_X509_Cert *cert = BSL_LIST_GetData(node);
            ret = HITLS_CFG_AddCertToStore(config, cert, TLS_CERT_STORE_TYPE_DEFAULT, true);
            if (ret != HITLS_SUCCESS) {
                AppPrintError("Failed to add CA-chain certificate to store: 0x%x\n", ret);
                ret = HITLS_APP_ERR_LOAD_CA;
                break;
            }
        }

        BSL_LIST_FREE(certlist, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
        hasLoadedCA = true;
    }

    /* If no CA certificate is configured, load default CA path */
    if (!hasLoadedCA) {
        ret = HITLS_CFG_LoadDefaultCAPath(config);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("Failed to load default CA path: 0x%x\n", ret);
            // Don't return error, just log warning - allow to continue without CA if needed
        }
    }

    ret = HITLS_CFG_SetVerifyNoneSupport(config, !verifyPeer);
    if (ret != HITLS_SUCCESS) {
        AppPrintError("Failed to disable server verification: 0x%x\n", ret);
        return HITLS_APP_ERR_SET_VERIFY;
    }
    ret = HITLS_CFG_SetClientVerifySupport(config, verifyPeer);
    if (ret != HITLS_SUCCESS) {
        AppPrintError("Failed to set client verification: 0x%x\n", ret);
        return HITLS_APP_ERR_SET_VERIFY;
    }
    if (verifyPeer) {
        ret = HITLS_CFG_SetNoClientCertSupport(config, false);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("Failed to require client certificate: 0x%x\n", ret);
            return HITLS_APP_ERR_SET_VERIFY;
        }
    }

    /* Set verification depth */
    if (verifyDepth > 0) {
        ret = HITLS_CFG_SetVerifyDepth(config, verifyDepth);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("Failed to set verification depth: 0x%x\n", ret);
            return HITLS_APP_ERR_SET_VERIFY;
        }
    }

    return HITLS_APP_SUCCESS;
}

int ConfigureTLCPCertificates(HITLS_Config *config, APP_CertConfig *certConfig)
{
    if (config == NULL || certConfig == NULL) {
        return HITLS_APP_INVALID_ARG;
    }

    int ret = HITLS_SUCCESS;

    /* Configure signature certificate */
    if (certConfig->tlcpSignCert && certConfig->tlcpSignKey) {
        HITLS_X509_Cert *sign_cert = LoadCertFromFile(certConfig->tlcpSignCert, certConfig->certFormat,
            certConfig->provider);
        CRYPT_EAL_PkeyCtx *sign_key = LoadTlcpKeyFromFile(certConfig, true);

        if (sign_cert && sign_key) {
            ret = HITLS_CFG_SetTlcpCertificate(config, sign_cert, false, false); /* Signature cert */
            if (ret != HITLS_SUCCESS) {
                HITLS_X509_CertFree(sign_cert);
                CRYPT_EAL_PkeyFreeCtx(sign_key);
                AppPrintError("Failed to set TLCP signature certificate: 0x%x\n", ret);
                return HITLS_APP_ERR_SET_TLCP_CERT;
            }
            ret = HITLS_CFG_SetTlcpPrivateKey(config, sign_key, false, false);
            if (ret != HITLS_SUCCESS) {
                CRYPT_EAL_PkeyFreeCtx(sign_key);
                AppPrintError("Failed to set TLCP signature private key: 0x%x\n", ret);
                return HITLS_APP_ERR_SET_TLCP_CERT;
            }
        } else {
            HITLS_X509_CertFree(sign_cert);
            CRYPT_EAL_PkeyFreeCtx(sign_key);
            return HITLS_APP_ERR_SET_TLCP_CERT;
        }
    }

    /* Configure encryption certificate */
    if (certConfig->tlcpEncCert && certConfig->tlcpEncKey) {
        HITLS_X509_Cert *enc_cert = LoadCertFromFile(certConfig->tlcpEncCert, certConfig->certFormat,
            certConfig->provider);
        CRYPT_EAL_PkeyCtx *enc_key = LoadTlcpKeyFromFile(certConfig, false);

        if (enc_cert && enc_key) {
            ret = HITLS_CFG_SetTlcpCertificate(config, enc_cert, false, true); /* Encryption cert */
            if (ret != HITLS_SUCCESS) {
                HITLS_X509_CertFree(enc_cert);
                CRYPT_EAL_PkeyFreeCtx(enc_key);
                AppPrintError("Failed to set TLCP encryption certificate: 0x%x\n", ret);
                return HITLS_APP_ERR_SET_TLCP_CERT;
            }
            ret = HITLS_CFG_SetTlcpPrivateKey(config, enc_key, false, true);
            if (ret != HITLS_SUCCESS) {
                CRYPT_EAL_PkeyFreeCtx(enc_key);
                AppPrintError("Failed to set TLCP encryption private key: 0x%x\n", ret);
                return HITLS_APP_ERR_SET_TLCP_CERT;
            }
        } else {
            HITLS_X509_CertFree(enc_cert);
            CRYPT_EAL_PkeyFreeCtx(enc_key);
            return HITLS_APP_ERR_SET_TLCP_CERT;
        }
    }

    return HITLS_APP_SUCCESS;
}

static int ConfigureTLSCertificate(HITLS_Config *config, APP_CertConfig *certConfig)
{
    const char *certFile = certConfig->cert;
    const char *keyFile = certConfig->key;

    /* Keep the legacy options working for TLS while applications migrate to -cert/-key. */
    if (certFile == NULL && keyFile == NULL) {
        certFile = certConfig->tlcpSignCert;
        keyFile = certConfig->tlcpSignKey;
    }
    if (certFile == NULL && keyFile == NULL) {
        return HITLS_APP_SUCCESS;
    }
    if (certFile == NULL || keyFile == NULL) {
        AppPrintError("Both -cert and -key must be specified for TLS\n");
        return HITLS_APP_OPT_VALUE_INVALID;
    }

    HITLS_X509_Cert *cert = LoadCertFromFile(certFile, certConfig->certFormat, certConfig->provider);
    if (cert == NULL) {
        return HITLS_APP_LOAD_CERT_FAIL;
    }
    CRYPT_EAL_PkeyCtx *key = LoadKeyFileWithProvider(keyFile, certConfig->keyFormat,
        certConfig->keyPass, certConfig->provider);
    if (key == NULL) {
        HITLS_X509_CertFree(cert);
        return HITLS_APP_LOAD_KEY_FAIL;
    }

    int32_t ret = HITLS_CFG_SetCertificate(config, cert, false);
    if (ret != HITLS_SUCCESS) {
        AppPrintError("Failed to set TLS certificate: 0x%x\n", ret);
        HITLS_X509_CertFree(cert);
        CRYPT_EAL_PkeyFreeCtx(key);
        return HITLS_APP_LOAD_CERT_FAIL;
    }
    ret = HITLS_CFG_SetPrivateKey(config, key, false);
    if (ret != HITLS_SUCCESS) {
        AppPrintError("Failed to set TLS private key: 0x%x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(key);
        return HITLS_APP_LOAD_KEY_FAIL;
    }
    ret = HITLS_CFG_CheckPrivateKey(config);
    if (ret != HITLS_SUCCESS) {
        AppPrintError("TLS certificate and private key do not match: 0x%x\n", ret);
        return HITLS_APP_LOAD_KEY_FAIL;
    }
    return HITLS_APP_SUCCESS;
}

int ConfigureProtocolCertificates(HITLS_Config *config, APP_CertConfig *certConfig, APP_ProtocolType protocol)
{
    if (config == NULL || certConfig == NULL) {
        return HITLS_APP_INVALID_ARG;
    }
    if (protocol == APP_PROTOCOL_TLCP || protocol == APP_PROTOCOL_DTLCP) {
        return ConfigureTLCPCertificates(config, certConfig);
    }
    return ConfigureTLSCertificate(config, certConfig);
}

int CreateTCPSocket(APP_NetworkAddr *addr, int timeout)
{
    if (addr == NULL || addr->host == NULL) {
        return -1;
    }

    int sockfd = BSL_SAL_Socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        AppPrintError("Failed to create socket: %s\n", strerror(errno));
        return -1;
    }

    /* Set socket timeout if specified */
    if (timeout > 0) {
        struct timeval tv;
        tv.tv_sec = timeout;
        tv.tv_usec = 0;
        BSL_SAL_SetSockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        BSL_SAL_SetSockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    /* Connect to server */
    struct sockaddr_in serverAdd;
    memset(&serverAdd, 0, sizeof(serverAdd));
    serverAdd.sin_family = AF_INET;
    serverAdd.sin_port = htons(addr->port);

    if (inet_pton(AF_INET, addr->host, &serverAdd.sin_addr) <= 0) {
        /* Try to resolve hostname */
        struct hostent *hostEntry = gethostbyname(addr->host);
        if (hostEntry == NULL) {
            AppPrintError("Failed to resolve hostname: %s\n", addr->host);
            BSL_SAL_SockClose(sockfd);
            return -1;
        }
        memcpy(&serverAdd.sin_addr, hostEntry->h_addr_list[0], (size_t)hostEntry->h_length);
    }

    if (BSL_SAL_SockConnect(sockfd, (BSL_SAL_SockAddr)&serverAdd, sizeof(serverAdd)) < 0) {
        AppPrintError("Failed to connect to %s:%d: %s\n", addr->host, addr->port, strerror(errno));
        BSL_SAL_SockClose(sockfd);
        return -1;
    }

    return sockfd;
}

int CreateUDPSocket(APP_NetworkAddr *addr, int timeout)
{
    (void)timeout; /* Suppress unused parameter warning */
    if (addr == NULL || addr->host == NULL) {
        return -1;
    }

    int sockfd = BSL_SAL_Socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        AppPrintError("Failed to create UDP socket: %s\n", strerror(errno));
        return -1;
    }

    /* Connect UDP socket to server */
    struct sockaddr_in serverAdd;
    memset(&serverAdd, 0, sizeof(serverAdd));
    serverAdd.sin_family = AF_INET;
    serverAdd.sin_port = htons(addr->port);

    if (inet_pton(AF_INET, addr->host, &serverAdd.sin_addr) <= 0) {
        /* Try to resolve hostname */
        struct hostent *hostEntry = gethostbyname(addr->host);
        if (hostEntry == NULL) {
            AppPrintError("Failed to resolve hostname: %s\n", addr->host);
            BSL_SAL_SockClose(sockfd);
            return -1;
        }
        memcpy(&serverAdd.sin_addr, hostEntry->h_addr_list[0], (size_t)hostEntry->h_length);
    }

    if (BSL_SAL_SockConnect(sockfd, (BSL_SAL_SockAddr)&serverAdd, sizeof(serverAdd)) < 0) {
        AppPrintError("Failed to connect UDP socket to %s:%d: %s\n", addr->host, addr->port, strerror(errno));
        BSL_SAL_SockClose(sockfd);
        return -1;
    }

    return sockfd;
}

int CreateTCPListenSocket(APP_NetworkAddr *addr, int backlog)
{
    int sockfd = BSL_SAL_Socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        AppPrintError("Failed to create listen socket: %s\n", strerror(errno));
        return -1;
    }

    /* Set socket options */
    int opt = 1;
    BSL_SAL_SetSockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    /* Bind to address */
    struct sockaddr_in bindAddr;
    memset(&bindAddr, 0, sizeof(bindAddr));
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_port = htons(addr->port);

    if (addr->host && strcmp(addr->host, "0.0.0.0") != 0) {
        if (inet_pton(AF_INET, addr->host, &bindAddr.sin_addr) <= 0) {
            AppPrintError("Invalid bind address: %s\n", addr->host);
            BSL_SAL_SockClose(sockfd);
            return -1;
        }
    } else {
        bindAddr.sin_addr.s_addr = INADDR_ANY;
    }

    if (BSL_SAL_SockBind(sockfd, (BSL_SAL_SockAddr)&bindAddr, sizeof(bindAddr)) < 0) {
        AppPrintError("Failed to bind to %s:%d: %s\n",
                      addr->host ? addr->host : "0.0.0.0", addr->port, strerror(errno));
        BSL_SAL_SockClose(sockfd);
        return -1;
    }

    if (BSL_SAL_SockListen(sockfd, backlog) < 0) {
        AppPrintError("Failed to listen: %s\n", strerror(errno));
        BSL_SAL_SockClose(sockfd);
        return -1;
    }

    return sockfd;
}

int CreateUDPListenSocket(APP_NetworkAddr *addr, int timeout)
{
    int sockfd = BSL_SAL_Socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        AppPrintError("Failed to create UDP listen socket: %s\n", strerror(errno));
        return -1;
    }

    if (timeout > 0) {
        struct timeval tv;
        tv.tv_sec = timeout;
        tv.tv_usec = 0;
        BSL_SAL_SetSockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        BSL_SAL_SetSockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    /* Bind to address */
    struct sockaddr_in bindAddr;
    memset(&bindAddr, 0, sizeof(bindAddr));
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_port = htons(addr->port);

    if (addr->host && strcmp(addr->host, "0.0.0.0") != 0) {
        if (inet_pton(AF_INET, addr->host, &bindAddr.sin_addr) <= 0) {
            AppPrintError("Invalid bind address: %s\n", addr->host);
            BSL_SAL_SockClose(sockfd);
            return -1;
        }
    } else {
        bindAddr.sin_addr.s_addr = INADDR_ANY;
    }

    if (BSL_SAL_SockBind(sockfd, (BSL_SAL_SockAddr)&bindAddr, sizeof(bindAddr)) < 0) {
        AppPrintError("Failed to bind UDP to %s:%d: %s\n",
                      addr->host ? addr->host : "0.0.0.0", addr->port, strerror(errno));
        BSL_SAL_SockClose(sockfd);
        return -1;
    }
    return sockfd;
}

#define HANDSHAKE_TIMEOUT_SEC 30

int AcceptTCPConnection(int listenFd)
{
    struct sockaddr_in clientAddr;
    socklen_t addrLen = sizeof(clientAddr);
    int flags = fcntl(listenFd, F_GETFL, 0);
    fcntl(listenFd, F_SETFL, flags | O_NONBLOCK);
    int clientFd = accept(listenFd, (struct sockaddr *)&clientAddr, &addrLen);
    if (clientFd < 0) {
        return -1;
    }

    struct timeval tv;
    tv.tv_sec = HANDSHAKE_TIMEOUT_SEC;
    tv.tv_usec = 0;
    if (setsockopt(clientFd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0 ||
        setsockopt(clientFd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) {
        AppPrintError("Failed to set TCP connection timeout: %s\n", strerror(errno));
        BSL_SAL_SockClose(clientFd);
        return -1;
    }

    /* Print client information */
    char clientIp[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &clientAddr.sin_addr, clientIp, INET_ADDRSTRLEN);
    AppPrintInfo("Accepted connection from %s:%d\n", clientIp, ntohs(clientAddr.sin_port));

    return clientFd;
}

void PrintConnectionInfo(HITLS_Ctx *ctx, bool showState)
{
    if (ctx == NULL) {
        return;
    }

    /* Print protocol version */
    uint16_t version;
    if (HITLS_GetNegotiatedVersion(ctx, &version) == HITLS_SUCCESS) {
        AppPrintInfo("Protocol version: ");
        switch (version) {
            case HITLS_VERSION_TLS12:
                AppPrintInfo("TLSv1.2\n");
                break;
            case HITLS_VERSION_TLS13:
                AppPrintInfo("TLSv1.3\n");
                break;
            case HITLS_VERSION_DTLS12:
                AppPrintInfo("DTLSv1.2\n");
                break;
            case HITLS_VERSION_TLCP_DTLCP11:
                AppPrintInfo("TLCP v1.1\n");
                break;
            default:
                AppPrintInfo("Unknown (0x%04x)\n", version);
                break;
        }
    }

    /* Print cipher suite */
    const HITLS_Cipher *cipher = HITLS_GetCurrentCipher(ctx);
    if (cipher != NULL) {
        AppPrintInfo("Cipher suite negotiated\n");
    }

    if (showState) {
        PrintHandshakeState(ctx);
    }
}

void PrintHandshakeState(HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }

    uint32_t state;
    if (HITLS_GetHandShakeState(ctx, &state) == HITLS_SUCCESS) {
        const char *stateStr = HITLS_GetStateString(state);
        AppPrintInfo("Handshake state: %s\n", stateStr ? stateStr : "Unknown");
    }
}

int ParseConnectString(const char *connectStr, APP_NetworkAddr *addr)
{
    if (connectStr == NULL || addr == NULL) {
        return HITLS_APP_INVALID_ARG;
    }

    size_t len = strlen(connectStr) + 1;
    char *strCopy = BSL_SAL_Malloc(len);
    if (strCopy == NULL) {
        AppPrintError("Failed to alloc memory.\n");
        return HITLS_APP_MEM_ALLOC_FAIL;
    }
    strcpy(strCopy, connectStr);

    char *colon_pos = strrchr(strCopy, ':');
    if (colon_pos == NULL) {
        /* No port specified, use default */
        addr->host = strCopy;
        addr->port = 443; /* Default HTTPS port */
        return HITLS_APP_SUCCESS;
    }

    *colon_pos = '\0';
    size_t host_len = strlen(strCopy) + 1;
    addr->host = BSL_SAL_Malloc(host_len);
    if (addr->host == NULL) {
        BSL_SAL_Free(strCopy);
        AppPrintError("Failed to alloc memory.");
        return HITLS_APP_MEM_ALLOC_FAIL;
    }
    (void)strcpy(addr->host, strCopy);

    addr->port = atoi(colon_pos + 1);

    BSL_SAL_Free(strCopy);

    if (addr->port <= 0 || addr->port > 65535) {
        BSL_SAL_Free(addr->host);
        addr->host = NULL;
        AppPrintError("Invalid port number in connect string\n");
        return HITLS_APP_INVALID_ARG;
    }
    return HITLS_APP_SUCCESS;
}

#include "hitls_debug.h"

static const char *HsMsgTypeName(uint8_t type)
{
    switch (type) {
        case 1: return "ClientHello";
        case 2: return "ServerHello";
        case 4: return "NewSessionTicket";
        case 8: return "EncryptedExtensions";
        case 11: return "Certificate";
        case 13: return "CertificateRequest";
        case 15: return "CertificateVerify";
        case 20: return "Finished";
        case 24: return "KeyUpdate";
        default: return "Unknown";
    }
}

#ifdef HITLS_TLS_MTC
static bool MsgHasTrustAnchorsExt(const uint8_t *exts, uint32_t extsLen, uint16_t *taLen)
{
    uint32_t off = 0;
    while (off + 4u <= extsLen) {
        uint16_t eType = BSL_ByteToUint16(&exts[off]);
        uint16_t eLen = BSL_ByteToUint16(&exts[off + 2u]);
        off += 4u;
        if (off + eLen > extsLen) {
            return false;
        }
        if (eType == 0xCA34u) {
            if (taLen != NULL) {
                *taLen = eLen;
            }
            return true;
        }
        off += eLen;
    }
    return false;
}

static void FormatMtcMsgTag(uint8_t hsType, const uint8_t *raw, uint32_t rawLen, char *tagBuf, size_t tagCap)
{
    tagBuf[0] = '\0';
    if (raw == NULL || rawLen < 4u) {
        return;
    }
    const uint8_t *body = raw + 4u;
    uint32_t bodyLen = rawLen - 4u;
    uint16_t taLen = 0;

    if (hsType == 1u) { /* ClientHello */
        uint32_t off = 2u + 32u;
        if (off >= bodyLen) {
            return;
        }
        off += 1u + body[off]; /* session_id */
        if (off + 2u > bodyLen) {
            return;
        }
        off += 2u + BSL_ByteToUint16(&body[off]); /* cipher_suites */
        if (off >= bodyLen) {
            return;
        }
        off += 1u + body[off]; /* compression_methods */
        if (off + 2u > bodyLen) {
            return;
        }
        uint32_t extLen = BSL_ByteToUint16(&body[off]);
        off += 2u;
        if (off + extLen <= bodyLen && MsgHasTrustAnchorsExt(body + off, extLen, &taLen)) {
            (void)snprintf(tagBuf, tagCap, " [+trust_anchors(%uB)]", (unsigned)taLen);
        }
    } else if (hsType == 8u && bodyLen >= 2u) { /* EncryptedExtensions */
        uint32_t extLen = BSL_ByteToUint16(body);
        if (2u + extLen <= bodyLen && MsgHasTrustAnchorsExt(body + 2u, extLen, &taLen)) {
            (void)snprintf(tagBuf, tagCap, " [+trust_anchors(%uB)]", (unsigned)taLen);
        }
    } else if (hsType == 11u && bodyLen >= 1u) { /* Certificate */
        uint32_t off = 1u + body[0]; /* request_context */
        if (off + 6u > bodyLen) {
            return;
        }
        off += 3u; /* certificate_list len */
        uint32_t c0Len = BSL_ByteToUint24(&body[off]);
        off += 3u;
        if (off + c0Len + 2u > bodyLen) {
            return;
        }
        off += c0Len;
        uint32_t extLen = BSL_ByteToUint16(&body[off]);
        off += 2u;
        if (off + extLen <= bodyLen && MsgHasTrustAnchorsExt(body + off, extLen, &taLen)) {
            (void)snprintf(tagBuf, tagCap, " [cert0=%uB +trust_anchors(%uB)]", (unsigned)c0Len, (unsigned)taLen);
        } else {
            (void)snprintf(tagBuf, tagCap, " [cert0=%uB]", (unsigned)c0Len);
        }
    }
}
#endif

void APP_MsgCallback(int32_t writePoint, int32_t tlsVersion, int32_t contentType,
                      const void *msg, uint32_t msgLen, HITLS_Ctx *ctx, void *arg)
{
    (void)ctx;
    (void)tlsVersion;
    const char *side = (const char *)arg;
    const char *dir = (writePoint == 1) ? ">>>" : "<<<";

    /* Skip internal types */
    if (contentType == 0x100 || contentType == 0x101) {
        return;
    }

    if (contentType == 22 && msg != NULL && msgLen >= 1) {
        uint8_t hsType = ((const uint8_t *)msg)[0];
        const char *name = HsMsgTypeName(hsType);
#ifdef HITLS_TLS_MTC
        char mtcTag[64];
        FormatMtcMsgTag(hsType, (const uint8_t *)msg, msgLen, mtcTag, sizeof(mtcTag));
        printf("  %s %s %s%s (%u bytes)\n", side, dir, name, mtcTag, msgLen);
#else
        printf("  %s %s %s (%u bytes)\n", side, dir, name, msgLen);
#endif
    } else if (contentType == 21 && msg != NULL && msgLen >= 2) {
        printf("  %s %s Alert level=%u desc=%u (%u bytes)\n", side, dir,
               ((const uint8_t *)msg)[0], ((const uint8_t *)msg)[1], msgLen);
    } else if (contentType == 20) {
        printf("  %s %s ChangeCipherSpec (%u bytes)\n", side, dir, msgLen);
    } else if (contentType == 23) {
        printf("  %s %s ApplicationData (%u bytes)\n", side, dir, msgLen);
    }
    (void)fflush(stdout);
#ifdef HITLS_TLS_MSG_DUMP
    HITLS_HsMsgDumpCb(writePoint, tlsVersion, contentType, msg, msgLen, ctx, stderr);
#endif
}

void APP_InfoCallback(const HITLS_Ctx *ctx, int32_t eventType, int32_t value)
{
    (void)ctx;
    (void)value;
    if (eventType & INDICATE_EVENT_HANDSHAKE_START) {
        printf("  --- Handshake Start ---\n");
    }
    if (eventType & INDICATE_EVENT_HANDSHAKE_DONE) {
        printf("  --- Handshake Done ---\n");
    }
    if (eventType & INDICATE_EVENT_ALERT) {
        const char *dir = (eventType & INDICATE_EVENT_WRITE) ? "sent" : "received";
        printf("  --- Alert %s: 0x%04x ---\n", dir, (unsigned)value);
    }
}

#ifdef HITLS_TLS_MTC

#define APP_MTC_MAX_CA_ID_LEN 32u
#define APP_MTC_MAX_PATTERN_LEN 255u
#define APP_MTC_MAX_HASH_LEN 64u
#define APP_MTC_MAX_LOG_ID_LEN 64u
#define APP_MTC_SHA256_DIGEST_LEN 32u
#define APP_MTC_MAX_SUBTREE_JSON_LEN (1024u * 1024u)
#define APP_MTC_SUBTREE_END_LIMIT (UINT64_C(1) << 48)
#define APP_MTC_JSON_KEY_MAX_LEN 64u
#define APP_MTC_JSON_HEX_MAX_LEN 256u

static bool AppMtcIsCanonicalOid(const uint8_t *id, uint32_t idLen)
{
    if (id == NULL || idLen == 0) {
        return false;
    }
    uint32_t off = 0;
    while (off < idLen) {
        if (id[off] == 0x80u) {
            return false;
        }
        bool ended = false;
        while (off < idLen) {
            if ((id[off++] & 0x80u) == 0) {
                ended = true;
                break;
            }
        }
        if (!ended) {
            return false;
        }
    }
    return true;
}

static void AppMtcInspectSubjectDn(const uint8_t *dnDer, uint32_t dnDerLen,
    bool *hasTrustAnchorId, uint8_t *caIdOut, uint32_t caIdOutCap, uint32_t *caIdOutLen)
{
    *hasTrustAnchorId = false;
    if (caIdOutLen != NULL) {
        *caIdOutLen = 0;
    }
    BslOidString *taOid = BSL_OBJ_GetOID(BSL_CID_RDNA_TRUST_ANCHOR_ID);
    if (taOid == NULL || taOid->octs == NULL || taOid->octetLen == 0) {
        return;
    }

    uint32_t seqHdr = 0, seqVal = 0, seqTot = 0;
    if (!BSL_ASN1_ReadDerTlv(dnDer, dnDerLen, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
            &seqHdr, &seqVal, &seqTot) || seqTot != dnDerLen) {
        return;
    }

    const uint8_t *p = dnDer + seqHdr;
    uint32_t rem = seqVal;
    uint32_t rdnCount = 0;
    uint32_t attrCountTotal = 0;
    const uint8_t *foundVal = NULL;
    uint32_t foundValLen = 0;
    bool foundTagOk = false;

    while (rem > 0) {
        uint32_t setHdr = 0, setVal = 0, setTot = 0;
        if (!BSL_ASN1_ReadDerTlv(p, rem, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET,
                &setHdr, &setVal, &setTot)) {
            return;
        }
        rdnCount++;
        const uint8_t *rp = p + setHdr;
        uint32_t rrem = setVal;
        while (rrem > 0) {
            uint32_t atvHdr = 0, atvVal = 0, atvTot = 0;
            if (!BSL_ASN1_ReadDerTlv(rp, rrem, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                    &atvHdr, &atvVal, &atvTot)) {
                return;
            }
            attrCountTotal++;
            const uint8_t *ap = rp + atvHdr;
            uint32_t arem = atvVal;
            uint32_t oidHdr = 0, oidVal = 0, oidTot = 0;
            if (!BSL_ASN1_ReadDerTlv(ap, arem, BSL_ASN1_TAG_OBJECT_ID, &oidHdr, &oidVal, &oidTot)) {
                return;
            }
            if (oidVal == taOid->octetLen && memcmp(ap + oidHdr, taOid->octs, oidVal) == 0) {
                *hasTrustAnchorId = true;
                const uint8_t *vp = ap + oidTot;
                uint32_t vrem = arem - oidTot;
                uint32_t valHdr = 0, valLen = 0, valTot = 0;
                if (BSL_ASN1_ReadDerTlv(vp, vrem, BSL_ASN1_TAG_RALATIVE_ID, &valHdr, &valLen, &valTot) &&
                    valTot == vrem && valLen > 0 && valLen <= APP_MTC_MAX_CA_ID_LEN &&
                    AppMtcIsCanonicalOid(vp + valHdr, valLen)) {
                    foundVal = vp + valHdr;
                    foundValLen = valLen;
                    foundTagOk = true;
                }
            }
            rp += atvTot;
            rrem -= atvTot;
        }
        p += setTot;
        rem -= setTot;
    }

    if (rdnCount == 1u && attrCountTotal == 1u && foundTagOk && foundVal != NULL &&
        caIdOut != NULL && caIdOutLen != NULL && foundValLen <= caIdOutCap) {
        (void)memcpy(caIdOut, foundVal, foundValLen);
        *caIdOutLen = foundValLen;
    }
}

typedef struct {
    uint64_t entryId;
    bool valid;
} AppErrSnapshot;

static void AppErrSnapshotSave(AppErrSnapshot *snap)
{
    if (snap == NULL) {
        return;
    }
    snap->entryId = 0;
    snap->valid = false;
#ifdef HITLS_BSL_ERR
    int32_t err = BSL_ERR_PeekLastErrorWithId(&snap->entryId);
    snap->valid = (err == BSL_SUCCESS || snap->entryId != 0u);
#endif
}

static void AppErrSnapshotRestore(const AppErrSnapshot *snap)
{
    if (snap == NULL || !snap->valid) {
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

static int32_t ClassifyMtcCaCert(HITLS_X509_Cert *caCert, bool *isMtcCa,
    uint8_t *caIdOut, uint32_t caIdOutCap, uint32_t *caIdOutLen)
{
    *isMtcCa = false;
    if (caIdOutLen != NULL) {
        *caIdOutLen = 0;
    }

    int32_t sigAlg = BSL_CID_UNKNOWN;
    if (HITLS_X509_CertCtrl(caCert, HITLS_X509_GET_SIGNALG, &sigAlg, sizeof(sigAlg)) == HITLS_PKI_SUCCESS &&
        (sigAlg == BSL_CID_ALG_UNSIGNED || sigAlg == BSL_CID_MTC_PROOF)) {
        *isMtcCa = true;
    }

    BslOidString *mtcCaOid = BSL_OBJ_GetOID(BSL_CID_PE_MTC_CA_SHA256);
    if (mtcCaOid != NULL && mtcCaOid->octs != NULL && mtcCaOid->octetLen > 0) {
        HITLS_X509_ExtGeneric ext = {0};
        ext.oid.data = (uint8_t *)mtcCaOid->octs;
        ext.oid.dataLen = mtcCaOid->octetLen;
        AppErrSnapshot extSnap;
        AppErrSnapshotSave(&extSnap);
#ifdef HITLS_BSL_ERR
        bool extSuppressed = BSL_ERR_PushSuppressBegin();
#endif
        int32_t extRet = HITLS_X509_CertCtrl(caCert, HITLS_X509_EXT_GET_GENERIC, &ext, sizeof(ext));
#ifdef HITLS_BSL_ERR
        BSL_ERR_PushSuppressEnd(extSuppressed);
#endif
        if (extRet == HITLS_PKI_SUCCESS) {
            BSL_SAL_FREE(ext.value.data);
            *isMtcCa = true;
        } else if (extRet == HITLS_X509_ERR_EXT_NOT_FOUND) {
            AppErrSnapshotRestore(&extSnap);
        } else {
#ifdef HITLS_BSL_ERR
            if (extSuppressed) {
                BSL_ERR_PUSH_ERROR(extRet);
            }
#endif
            return extRet;
        }
    }

    BslList *subjectList = NULL;
    if (HITLS_X509_CertCtrl(caCert, HITLS_X509_GET_SUBJECT_DN,
            &subjectList, sizeof(subjectList)) == HITLS_PKI_SUCCESS &&
        subjectList != NULL && BSL_LIST_COUNT(subjectList) > 0) {
        BSL_Buffer subjectDn = {0};
        int32_t dnRet = HITLS_X509_CertCtrl(caCert, HITLS_X509_GET_ENCODE_SUBJECT_DN,
            &subjectDn, sizeof(BSL_Buffer *));
        if (dnRet == HITLS_PKI_SUCCESS && subjectDn.data != NULL) {
            bool hasTaRdn = false;
            AppMtcInspectSubjectDn(subjectDn.data, subjectDn.dataLen, &hasTaRdn,
                caIdOut, caIdOutCap, caIdOutLen);
            BSL_SAL_FREE(subjectDn.data);
            if (hasTaRdn) {
                *isMtcCa = true;
            }
        } else {
            BSL_SAL_FREE(subjectDn.data);
            if (dnRet != HITLS_PKI_SUCCESS) {
                return dnRet;
            }
        }
    }
    return HITLS_APP_SUCCESS;
}

static int32_t DecodeHexSlice(const char *hex, uint32_t hexLen, uint8_t *out, uint32_t *outLen)
{
    if (hex == NULL || out == NULL || outLen == NULL || hexLen == 0 || (hexLen % 2u) != 0) {
        return HITLS_APP_INVALID_ARG;
    }
    uint32_t byteLen = hexLen / 2u;
    if (byteLen > *outLen) {
        return HITLS_APP_INVALID_ARG;
    }
    char *tmp = (char *)BSL_SAL_Malloc(hexLen + 1u);
    if (tmp == NULL) {
        return HITLS_MEMALLOC_FAIL;
    }
    (void)memcpy(tmp, hex, hexLen);
    tmp[hexLen] = '\0';
    uint32_t cap = *outLen;
    int32_t ret = HITLS_APP_HexToBytes(tmp, out, &cap);
    BSL_SAL_FREE(tmp);
    if (ret != HITLS_APP_SUCCESS) {
        return ret;
    }
    if (cap != byteLen) {
        return HITLS_APP_INVALID_ARG;
    }
    *outLen = cap;
    return HITLS_APP_SUCCESS;
}

static const uint8_t *AppMtcMemFind(const uint8_t *hay, uint32_t hayLen, const char *needle)
{
    uint32_t nLen = (uint32_t)strlen(needle);
    if (nLen == 0 || hayLen < nLen) {
        return NULL;
    }
    for (uint32_t i = 0; i + nLen <= hayLen; i++) {
        if (memcmp(hay + i, needle, nLen) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

typedef struct {
    bool hasProps;
    bool hasAnchorId;
    uint8_t anchorId[APP_MTC_MAX_CA_ID_LEN];
    uint32_t anchorIdLen;
    uint8_t *rawBlob;
    uint32_t rawBlobLen;
    uint8_t *groupsPayload;
    uint32_t groupsPayloadLen;
} AppMtcEmbeddedProps;

static void FreeEmbeddedProps(AppMtcEmbeddedProps *ep)
{
    if (ep == NULL) {
        return;
    }
    BSL_SAL_FREE(ep->rawBlob);
    BSL_SAL_FREE(ep->groupsPayload);
    (void)memset(ep, 0, sizeof(*ep));
}

static HITLS_Config *CreateMtcStageConfig(HITLS_Config *config)
{
    HITLS_Config *stageCfg = HITLS_CFG_ProviderNewTLS13Config(
        LIBCTX_FROM_CONFIG(config), ATTRIBUTE_FROM_CONFIG(config));
    if (stageCfg == NULL) {
        return NULL;
    }
    if (HITLS_CFG_SetMtcSupport(stageCfg, true) != HITLS_SUCCESS) {
        HITLS_CFG_FreeConfig(stageCfg);
        return NULL;
    }
    (void)HITLS_CFG_SetDefaultPasswordCb(stageCfg, HITLS_CFG_GetDefaultPasswordCb(config));
    (void)HITLS_CFG_SetDefaultPasswordCbUserdata(stageCfg, HITLS_CFG_GetDefaultPasswordCbUserdata(config));
#ifdef HITLS_TLS_FEATURE_SECURITY
    int32_t secLevel = 0;
    if (HITLS_CFG_GetSecurityLevel(config, &secLevel) == HITLS_SUCCESS) {
        (void)HITLS_CFG_SetSecurityLevel(stageCfg, secLevel);
    }
    (void)HITLS_CFG_SetSecurityCb(stageCfg, HITLS_CFG_GetSecurityCb(config));
    (void)HITLS_CFG_SetSecurityExData(stageCfg, HITLS_CFG_GetSecurityExData(config));
#endif
    return stageCfg;
}

static int32_t ExtractEmbeddedPropsFromPemFile(const char *certFile, AppMtcEmbeddedProps *ep)
{
    (void)memset(ep, 0, sizeof(*ep));
    uint8_t *fileData = NULL;
    uint32_t fileLen = 0;
    int32_t ret = BSL_SAL_ReadFile(certFile, &fileData, &fileLen);
    if (ret != BSL_SUCCESS || fileData == NULL || fileLen == 0) {
        BSL_SAL_FREE(fileData);
        return HITLS_APP_LOAD_CERT_FAIL;
    }

    static const char beginHdr[] = "-----BEGIN CERTIFICATE PROPERTIES-----";
    static const char endHdr[] = "-----END CERTIFICATE PROPERTIES-----";
    const uint8_t *found = AppMtcMemFind(fileData, fileLen, beginHdr);
    if (found == NULL) {
        BSL_SAL_FREE(fileData);
        return HITLS_APP_SUCCESS;
    }

    ep->hasProps = true;
    const uint8_t *first = fileData;
    uint32_t firstLen = fileLen;
    while (firstLen > 0 && (*first == ' ' || *first == '\t' || *first == '\r' || *first == '\n')) {
        first++;
        firstLen--;
    }
    uint32_t beginLen = (uint32_t)strlen(beginHdr);
    uint32_t foundOff = (uint32_t)(found - fileData);
    if (first != found ||
        AppMtcMemFind(found + beginLen, fileLen - foundOff - beginLen, beginHdr) != NULL) {
        BSL_SAL_FREE(fileData);
        return HITLS_MTC_ERR_PROPS_FORMAT;
    }

    uint32_t sliceLen = fileLen - foundOff;
    char *pemBuf = (char *)BSL_SAL_Malloc(sliceLen + 1u);
    if (pemBuf == NULL) {
        BSL_SAL_FREE(fileData);
        return HITLS_MEMALLOC_FAIL;
    }
    (void)memcpy(pemBuf, found, sliceLen);
    pemBuf[sliceLen] = '\0';
    BSL_SAL_FREE(fileData);

    BSL_PEM_Symbol sym = {beginHdr, endHdr};
    char *cursor = pemBuf;
    uint32_t cursorLen = sliceLen;
    uint8_t *blob = NULL;
    uint32_t blobLen = 0;
    ret = BSL_PEM_DecodePemToAsn1(&cursor, &cursorLen, &sym, &blob, &blobLen);
    BSL_SAL_FREE(pemBuf);
    if (ret != BSL_SUCCESS || blob == NULL) {
        BSL_SAL_FREE(blob);
        return HITLS_MTC_ERR_PROPS_FORMAT;
    }

    if (blobLen < sizeof(uint16_t) || BSL_ByteToUint16(blob) != blobLen - sizeof(uint16_t)) {
        BSL_SAL_FREE(blob);
        return HITLS_MTC_ERR_PROPS_LEN;
    }

    uint32_t off = sizeof(uint16_t);
    uint16_t lastType = 0;
    bool firstProp = true;
    ret = HITLS_APP_SUCCESS;
    while (off < blobLen) {
        if (blobLen - off < 4u) {
            ret = HITLS_MTC_ERR_PROPS_LEN;
            break;
        }
        uint16_t propType = BSL_ByteToUint16(&blob[off]);
        uint16_t propLen = BSL_ByteToUint16(&blob[off + 2u]);
        off += 4u;
        if (propLen > blobLen - off) {
            ret = HITLS_MTC_ERR_PROPS_LEN;
            break;
        }
        if (!firstProp && propType <= lastType) {
            ret = HITLS_MTC_ERR_PROPS_TYPE;
            break;
        }
        firstProp = false;
        lastType = propType;
        if (propType == 0u) {
            if (propLen == 0 || propLen > APP_MTC_MAX_CA_ID_LEN) {
                ret = HITLS_MTC_ERR_PROPS_OID;
                break;
            }
            (void)memcpy(ep->anchorId, &blob[off], propLen);
            ep->anchorIdLen = propLen;
            ep->hasAnchorId = true;
        } else if (propType == 1u) {
            if (propLen == 0) {
                ret = HITLS_MTC_ERR_PROPS_LEN;
                break;
            }
            ep->groupsPayload = (uint8_t *)BSL_SAL_Dump(&blob[off], propLen);
            if (ep->groupsPayload == NULL) {
                ret = HITLS_MEMALLOC_FAIL;
                break;
            }
            ep->groupsPayloadLen = propLen;
        }
        off += propLen;
    }
    if (ret != HITLS_APP_SUCCESS) {
        BSL_SAL_FREE(blob);
        FreeEmbeddedProps(ep);
        return ret;
    }
    ep->rawBlob = blob;
    ep->rawBlobLen = blobLen;
    return ret;
}

static int32_t LoadMtcSlotWithProps(HITLS_Config *config, HITLS_MtcCertMode mode,
    const char *certFile, const char *keyFile, const char *anchorIdHex, const char *patternHex)
{
    uint8_t anchorId[APP_MTC_MAX_CA_ID_LEN];
    uint32_t anchorIdLen = 0;
    uint8_t patternData[APP_MTC_MAX_PATTERN_LEN];
    uint32_t patternLen = 0;
    AppMtcEmbeddedProps embedded = {0};
    uint8_t *propHeap = NULL;
    HITLS_CERT_X509 *cert = NULL;
    HITLS_CERT_Key *key = NULL;
    int32_t ret = HITLS_APP_SUCCESS;

    if (anchorIdHex != NULL) {
        size_t hexLen = strlen(anchorIdHex);
        anchorIdLen = sizeof(anchorId);
        if (hexLen == 0 || (hexLen % 2u) != 0 || hexLen > sizeof(anchorId) * 2u ||
            HITLS_APP_HexToBytes(anchorIdHex, anchorId, &anchorIdLen) != HITLS_APP_SUCCESS ||
            anchorIdLen == 0) {
            AppPrintError("MTC server: invalid --mtc_anchor_id (expected even-length hex of 1..32 bytes)\n");
            return HITLS_APP_INVALID_ARG;
        }
    }

    if (patternHex != NULL) {
        size_t hexLen = strlen(patternHex);
        patternLen = sizeof(patternData);
        if (hexLen == 0 || (hexLen % 2u) != 0 || hexLen > sizeof(patternData) * 2u ||
            HITLS_APP_HexToBytes(patternHex, patternData, &patternLen) != HITLS_APP_SUCCESS ||
            patternLen == 0) {
            AppPrintError("MTC server: invalid --mtc_landmark_pattern (expected even-length hex of 1..255 bytes)\n");
            return HITLS_APP_INVALID_ARG;
        }
    }

    ret = ExtractEmbeddedPropsFromPemFile(certFile, &embedded);
    if (ret != HITLS_APP_SUCCESS) {
        AppPrintError("MTC server: failed to parse embedded CERTIFICATE PROPERTIES in %s (0x%x)\n", certFile, ret);
        return ret;
    }

    if (anchorIdHex != NULL) {
        if (embedded.hasAnchorId && AppMtcIsCanonicalOid(anchorId, anchorIdLen) &&
            (anchorIdLen != embedded.anchorIdLen ||
             memcmp(anchorId, embedded.anchorId, anchorIdLen) != 0)) {
            AppPrintError("MTC server: --mtc_anchor_id mismatches embedded CERTIFICATE PROPERTIES in %s\n", certFile);
            FreeEmbeddedProps(&embedded);
            return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
        }
    } else if (embedded.hasAnchorId) {
        (void)memcpy(anchorId, embedded.anchorId, embedded.anchorIdLen);
        anchorIdLen = embedded.anchorIdLen;
    } else {
        AppPrintError("MTC server: --mtc_anchor_id is required with --mtc_landmark_pattern when cert lacks "
            "CERTIFICATE PROPERTIES\n");
        FreeEmbeddedProps(&embedded);
        return HITLS_APP_INVALID_ARG;
    }

    /* Wire CertificatePropertyList:
     *   u16 totalLen
     *   prop 0 (trust_anchor_id): u16 0, u16 anchorIdLen, anchorId[anchorIdLen]
     *   prop 1 (trust_anchor_groups, optional): u16 1, u16 groupsLen, groupsPayload */
    uint32_t prop1PayloadLen = 0;
    bool hasProp1 = false;
    if (patternHex != NULL) {
        hasProp1 = true;
        prop1PayloadLen = 3u + patternLen; /* u16 listLen + u8 patternLen + patternData */
    } else if (embedded.groupsPayload != NULL && embedded.groupsPayloadLen > 0) {
        hasProp1 = true;
        prop1PayloadLen = embedded.groupsPayloadLen;
    }

    uint32_t bodyLen = 4u + anchorIdLen + (hasProp1 ? (4u + prop1PayloadLen) : 0u);
    if (bodyLen > UINT16_MAX) {
        AppPrintError("MTC server: certificate properties exceed wire limit\n");
        FreeEmbeddedProps(&embedded);
        return HITLS_APP_INVALID_ARG;
    }

    uint8_t stackPropBuf[2u + 4u + APP_MTC_MAX_CA_ID_LEN + 4u + 3u + APP_MTC_MAX_PATTERN_LEN];
    uint32_t propTotal = 2u + bodyLen;
    uint8_t *propBuf = stackPropBuf;
    if (propTotal > sizeof(stackPropBuf)) {
        propHeap = (uint8_t *)BSL_SAL_Malloc(propTotal);
        if (propHeap == NULL) {
            FreeEmbeddedProps(&embedded);
            return HITLS_MEMALLOC_FAIL;
        }
        propBuf = propHeap;
    }

    uint32_t off = 0;
    BSL_Uint16ToByte((uint16_t)bodyLen, &propBuf[off]);
    off += 2u;
    BSL_Uint16ToByte(0u, &propBuf[off]);
    off += 2u;
    BSL_Uint16ToByte((uint16_t)anchorIdLen, &propBuf[off]);
    off += 2u;
    (void)memcpy(&propBuf[off], anchorId, anchorIdLen);
    off += anchorIdLen;
    if (hasProp1) {
        BSL_Uint16ToByte(1u, &propBuf[off]);
        off += 2u;
        BSL_Uint16ToByte((uint16_t)prop1PayloadLen, &propBuf[off]);
        off += 2u;
        if (patternHex != NULL) {
            BSL_Uint16ToByte((uint16_t)(1u + patternLen), &propBuf[off]);
            off += 2u;
            propBuf[off++] = (uint8_t)patternLen;
            (void)memcpy(&propBuf[off], patternData, patternLen);
            off += patternLen;
        } else {
            (void)memcpy(&propBuf[off], embedded.groupsPayload, embedded.groupsPayloadLen);
            off += embedded.groupsPayloadLen;
        }
    }

    cert = HITLS_CFG_ParseCert(config, (const uint8_t *)certFile, (uint32_t)strlen(certFile),
        TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_PEM);
    if (cert == NULL) {
        AppPrintError("MTC server: failed to parse cert %s\n", certFile);
        ret = HITLS_APP_LOAD_CERT_FAIL;
        goto EXIT;
    }
    key = HITLS_CFG_ParseKey(config, (const uint8_t *)keyFile, (uint32_t)strlen(keyFile),
        TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_PEM);
    if (key == NULL) {
        AppPrintError("MTC server: failed to parse key %s\n", keyFile);
        ret = HITLS_APP_LOAD_KEY_FAIL;
        goto EXIT;
    }

    if (patternHex != NULL && embedded.rawBlob != NULL) {
        HITLS_Config *propCheckCfg = CreateMtcStageConfig(config);
        if (propCheckCfg == NULL) {
            ret = HITLS_MEMALLOC_FAIL;
            goto EXIT;
        }
        const uint8_t *checkBlob = embedded.rawBlob;
        uint32_t checkBlobLen = embedded.rawBlobLen;
        uint8_t *synthCheck = NULL;
        if (!embedded.hasAnchorId && embedded.groupsPayload != NULL && embedded.groupsPayloadLen > 0) {
            uint32_t synthBody = 4u + anchorIdLen + 4u + embedded.groupsPayloadLen;
            if (synthBody > UINT16_MAX) {
                HITLS_CFG_FreeConfig(propCheckCfg);
                AppPrintError("MTC server: embedded CERTIFICATE PROPERTIES in %s exceed wire limit\n", certFile);
                ret = HITLS_APP_INVALID_ARG;
                goto EXIT;
            }
            synthCheck = (uint8_t *)BSL_SAL_Malloc(2u + synthBody);
            if (synthCheck == NULL) {
                HITLS_CFG_FreeConfig(propCheckCfg);
                ret = HITLS_MEMALLOC_FAIL;
                goto EXIT;
            }
            uint32_t sOff = 0;
            BSL_Uint16ToByte((uint16_t)synthBody, &synthCheck[sOff]);
            sOff += 2u;
            BSL_Uint16ToByte(0u, &synthCheck[sOff]);
            sOff += 2u;
            BSL_Uint16ToByte((uint16_t)anchorIdLen, &synthCheck[sOff]);
            sOff += 2u;
            (void)memcpy(&synthCheck[sOff], anchorId, anchorIdLen);
            sOff += anchorIdLen;
            BSL_Uint16ToByte(1u, &synthCheck[sOff]);
            sOff += 2u;
            BSL_Uint16ToByte((uint16_t)embedded.groupsPayloadLen, &synthCheck[sOff]);
            sOff += 2u;
            (void)memcpy(&synthCheck[sOff], embedded.groupsPayload, embedded.groupsPayloadLen);
            sOff += embedded.groupsPayloadLen;
            checkBlob = synthCheck;
            checkBlobLen = sOff;
        }
        ret = HITLS_CFG_SetMtcCertAndKey(propCheckCfg, mode, cert, key, checkBlob, checkBlobLen, true);
        BSL_SAL_FREE(synthCheck);
        HITLS_CFG_FreeConfig(propCheckCfg);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("MTC server: invalid embedded CERTIFICATE PROPERTIES in %s (0x%x)\n", certFile, ret);
            goto EXIT;
        }
    }

    ret = HITLS_CFG_SetMtcCertAndKey(config, mode, cert, key, propBuf, off, false);
    if (ret != HITLS_SUCCESS) {
        AppPrintError("MTC server: failed to set MTC cert/key properties (0x%x)\n", ret);
        goto EXIT;
    }
    cert = NULL;
    key = NULL;
    ret = HITLS_APP_SUCCESS;

EXIT:
    if (cert != NULL) {
        HITLS_X509_CertFree((HITLS_X509_Cert *)cert);
    }
    if (key != NULL) {
        CRYPT_EAL_PkeyFreeCtx((CRYPT_EAL_PkeyCtx *)key);
    }
    BSL_SAL_FREE(propHeap);
    FreeEmbeddedProps(&embedded);
    return ret;
}

/* Add the non-leaf certs of a PEM bundle to the send chain, so clients that pick the
 * X.509 fallback receive the full chain (leaf itself is loaded via LoadCertFile). */
static int32_t LoadX509ChainExtras(HITLS_Config *config, const char *certFile)
{
    HITLS_X509_List *certList = NULL;
    int32_t ret = HITLS_X509_CertParseBundleFile(BSL_FORMAT_PEM, certFile, &certList);
    if (ret != HITLS_SUCCESS) {
        AppPrintError("MTC server: failed to parse X.509 bundle %s (0x%x)\n", certFile, ret);
        return ret;
    }
    bool leaf = true;
    for (BslListNode *node = BSL_LIST_FirstNode(certList); node != NULL;
        node = BSL_LIST_GetNextNode(certList, node)) {
        if (leaf) { /* first cert is the device cert, already set */
            leaf = false;
            continue;
        }
        HITLS_X509_Cert *cert = BSL_LIST_GetData(node);
        ret = HITLS_CFG_AddChainCert(config, cert, true);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("MTC server: failed to add chain cert from %s (0x%x)\n", certFile, ret);
            break;
        }
    }
    BSL_LIST_FREE(certList, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    return ret;
}

int32_t ConfigureMtcServer(HITLS_Config *config, const HITLS_MtcServerCfg *mtc)
{
    if (config == NULL || mtc == NULL || (mtc->standaloneCert == NULL && mtc->landmarkCert == NULL)) {
        AppPrintError("MTC server: config and --mtc_cert are required\n");
        return HITLS_APP_INVALID_ARG;
    }
    if (mtc->mtcKey == NULL) {
        AppPrintError("MTC server: --mtc_key is required\n");
        return HITLS_APP_INVALID_ARG;
    }

    if (mtc->forceLandmark && mtc->landmarkCert != NULL) {
        AppPrintError("MTC server: --mtc_landmark cannot be combined with --mtc_landmark_cert\n");
        return HITLS_APP_INVALID_ARG;
    }

    bool threeWay = (mtc->landmarkCert != NULL) || (mtc->x509Cert != NULL);
    bool certAsLandmark = mtc->forceLandmark && (mtc->landmarkCert == NULL);
    bool hasLandmarkTarget = certAsLandmark || (mtc->landmarkCert != NULL);
    if (mtc->landmarkPattern != NULL && !hasLandmarkTarget) {
        AppPrintError("MTC server: --mtc_landmark_pattern requires --mtc_landmark or --mtc_landmark_cert\n");
        return HITLS_APP_INVALID_ARG;
    }
    if (threeWay && mtc->anchorId != NULL && mtc->landmarkPattern == NULL &&
        mtc->standaloneCert != NULL && mtc->landmarkCert != NULL) {
        AppPrintError("MTC server: --mtc_anchor_id is ambiguous when both --mtc_cert and --mtc_landmark_cert "
            "are set without --mtc_landmark_pattern\n");
        return HITLS_APP_INVALID_ARG;
    }

    int32_t ret = HITLS_CFG_SetMtcSupport(config, true);
    if (ret != HITLS_SUCCESS) {
        AppPrintError("MTC server: failed to enable MTC support: 0x%x\n", ret);
        return ret;
    }

    if (!threeWay) {
        HITLS_MtcCertMode mode = mtc->forceLandmark ? HITLS_MTC_CERT_MODE_LANDMARK : HITLS_MTC_CERT_MODE_STANDALONE;
        if (mtc->anchorId != NULL || mtc->landmarkPattern != NULL) {
            return LoadMtcSlotWithProps(config, mode, mtc->standaloneCert, mtc->mtcKey,
                mtc->anchorId, mtc->landmarkPattern);
        }
        ret = HITLS_CFG_LoadMtcCertAndKeyFile(config, mode, mtc->standaloneCert, TLS_PARSE_FORMAT_PEM,
            mtc->mtcKey, TLS_PARSE_FORMAT_PEM);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("MTC server: failed to load %s cert/key (%s): 0x%x\n",
                mtc->forceLandmark ? "landmark" : "standalone", mtc->standaloneCert, ret);
            return ret;
        }
        return HITLS_APP_SUCCESS;
    }

    /* Three-way adaptive mode: load each cert set into its own slot; the per-connection
     * choice follows the ClientHello (see HITLS_MtcServerCfg doc). */
    if (mtc->x509Cert != NULL) {
        const char *x509Key = (mtc->x509Key != NULL) ? mtc->x509Key : mtc->mtcKey;
        ret = HITLS_CFG_LoadCertFile(config, mtc->x509Cert, TLS_PARSE_FORMAT_PEM);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("MTC server: failed to load X.509 cert %s (0x%x)\n", mtc->x509Cert, ret);
            return ret;
        }
        ret = HITLS_CFG_LoadKeyFile(config, x509Key, TLS_PARSE_FORMAT_PEM);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("MTC server: failed to load X.509 key %s (0x%x)\n", x509Key, ret);
            return ret;
        }
        ret = HITLS_CFG_CheckPrivateKey(config);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("MTC server: X.509 cert %s and key %s do not match (0x%x)\n",
                mtc->x509Cert, x509Key, ret);
            return ret;
        }
        ret = LoadX509ChainExtras(config, mtc->x509Cert);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }
    if (mtc->standaloneCert != NULL) {
        HITLS_MtcCertMode slotMode =
            certAsLandmark ? HITLS_MTC_CERT_MODE_LANDMARK : HITLS_MTC_CERT_MODE_STANDALONE;
        bool hasPropsOverride = certAsLandmark ?
            (mtc->anchorId != NULL || mtc->landmarkPattern != NULL) :
            (mtc->landmarkCert == NULL && mtc->anchorId != NULL);
        if (hasPropsOverride) {
            ret = LoadMtcSlotWithProps(config, slotMode, mtc->standaloneCert, mtc->mtcKey,
                mtc->anchorId, certAsLandmark ? mtc->landmarkPattern : NULL);
        } else {
            ret = HITLS_CFG_LoadMtcCertAndKeyFile(config, slotMode,
                mtc->standaloneCert, TLS_PARSE_FORMAT_PEM, mtc->mtcKey, TLS_PARSE_FORMAT_PEM);
            if (ret != HITLS_SUCCESS) {
                AppPrintError("MTC server: failed to load %s MTC cert %s (0x%x)\n",
                    certAsLandmark ? "landmark" : "standalone", mtc->standaloneCert, ret);
            }
        }
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }
    if (mtc->landmarkCert != NULL) {
        if (mtc->landmarkPattern != NULL || mtc->anchorId != NULL) {
            ret = LoadMtcSlotWithProps(config, HITLS_MTC_CERT_MODE_LANDMARK,
                mtc->landmarkCert, mtc->mtcKey, mtc->anchorId, mtc->landmarkPattern);
        } else {
            ret = HITLS_CFG_LoadMtcCertAndKeyFile(config, HITLS_MTC_CERT_MODE_LANDMARK,
                mtc->landmarkCert, TLS_PARSE_FORMAT_PEM, mtc->mtcKey, TLS_PARSE_FORMAT_PEM);
            if (ret != HITLS_SUCCESS) {
                AppPrintError("MTC server: failed to load landmark MTC cert %s (0x%x)\n",
                    mtc->landmarkCert, ret);
            }
        }
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }
    return HITLS_APP_SUCCESS;
}

typedef struct {
    const char *buf;
    uint32_t len;
    uint32_t pos;
    uint32_t line;
    uint32_t col;
} MtcJsonReader;

static bool JsonIsWs(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r';
}

static char JsonAdvance(MtcJsonReader *r)
{
    char ch = r->buf[r->pos++];
    if (ch == '\n') {
        r->line++;
        r->col = 1u;
    } else {
        r->col++;
    }
    return ch;
}

static void JsonSkipWs(MtcJsonReader *r)
{
    while (r->pos < r->len && JsonIsWs(r->buf[r->pos])) {
        (void)JsonAdvance(r);
    }
}

static bool JsonHexNibble(char ch, uint32_t *val)
{
    if (ch >= '0' && ch <= '9') {
        *val = (uint32_t)(ch - '0');
        return true;
    }
    if (ch >= 'a' && ch <= 'f') {
        *val = (uint32_t)(ch - 'a' + 10);
        return true;
    }
    if (ch >= 'A' && ch <= 'F') {
        *val = (uint32_t)(ch - 'A' + 10);
        return true;
    }
    return false;
}

static bool JsonParseHex4(MtcJsonReader *r, uint32_t *out)
{
    uint32_t v = 0;
    for (uint32_t i = 0; i < 4u; i++) {
        uint32_t nib = 0;
        if (r->pos >= r->len || !JsonHexNibble(r->buf[r->pos], &nib)) {
            return false;
        }
        (void)JsonAdvance(r);
        v = (v << 4) | nib;
    }
    *out = v;
    return true;
}

static void JsonAppendByte(char *out, uint32_t outCap, uint32_t *outLen, bool *overflow, uint8_t byte)
{
    if (*outLen + 1u < outCap) {
        out[(*outLen)++] = (char)byte;
    } else {
        *overflow = true;
    }
}

static void JsonAppendUtf8(char *out, uint32_t outCap, uint32_t *outLen, bool *overflow, uint32_t cp)
{
    if (cp <= 0x7Fu) {
        JsonAppendByte(out, outCap, outLen, overflow, (uint8_t)cp);
    } else if (cp <= 0x7FFu) {
        JsonAppendByte(out, outCap, outLen, overflow, (uint8_t)(0xC0u | (cp >> 6)));
        JsonAppendByte(out, outCap, outLen, overflow, (uint8_t)(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        JsonAppendByte(out, outCap, outLen, overflow, (uint8_t)(0xE0u | (cp >> 12)));
        JsonAppendByte(out, outCap, outLen, overflow, (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu)));
        JsonAppendByte(out, outCap, outLen, overflow, (uint8_t)(0x80u | (cp & 0x3Fu)));
    } else {
        JsonAppendByte(out, outCap, outLen, overflow, (uint8_t)(0xF0u | (cp >> 18)));
        JsonAppendByte(out, outCap, outLen, overflow, (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu)));
        JsonAppendByte(out, outCap, outLen, overflow, (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu)));
        JsonAppendByte(out, outCap, outLen, overflow, (uint8_t)(0x80u | (cp & 0x3Fu)));
    }
}

static bool JsonParseString(MtcJsonReader *r, const char *fieldName,
    char *out, uint32_t outCap, uint32_t *outLen, bool *overflow)
{
    *outLen = 0;
    *overflow = false;
    out[0] = '\0';
    if (r->pos >= r->len || r->buf[r->pos] != '"') {
        if (fieldName != NULL) {
            AppPrintError("MTC trusted subtree: field \"%s\" must be a JSON string at offset %u (line %u, col %u)\n",
                fieldName, r->pos, r->line, r->col);
        } else {
            AppPrintError("MTC trusted subtree: expected JSON string key at offset %u (line %u, col %u)\n",
                r->pos, r->line, r->col);
        }
        return false;
    }
    uint32_t startPos = r->pos;
    uint32_t startLine = r->line;
    uint32_t startCol = r->col;
    (void)JsonAdvance(r); /* opening quote */

    while (r->pos < r->len) {
        unsigned char uch = (unsigned char)r->buf[r->pos];
        if (uch == '"') {
            (void)JsonAdvance(r);
            out[*outLen] = '\0';
            return true;
        }
        if (uch < 0x20u) {
            AppPrintError("MTC trusted subtree: unescaped control character in string at offset %u (line %u, col %u)\n",
                r->pos, r->line, r->col);
            return false;
        }
        if (uch != '\\') {
            (void)JsonAdvance(r);
            JsonAppendByte(out, outCap, outLen, overflow, uch);
            continue;
        }
        uint32_t escPos = r->pos;
        uint32_t escLine = r->line;
        uint32_t escCol = r->col;
        (void)JsonAdvance(r);
        if (r->pos >= r->len) {
            AppPrintError("MTC trusted subtree: unterminated escape sequence at offset %u (line %u, col %u)\n",
                escPos, escLine, escCol);
            return false;
        }
        char esc = JsonAdvance(r);
        switch (esc) {
            case '"':  JsonAppendByte(out, outCap, outLen, overflow, '"'); break;
            case '\\': JsonAppendByte(out, outCap, outLen, overflow, '\\'); break;
            case '/':  JsonAppendByte(out, outCap, outLen, overflow, '/'); break;
            case 'b':  JsonAppendByte(out, outCap, outLen, overflow, '\b'); break;
            case 'f':  JsonAppendByte(out, outCap, outLen, overflow, '\f'); break;
            case 'n':  JsonAppendByte(out, outCap, outLen, overflow, '\n'); break;
            case 'r':  JsonAppendByte(out, outCap, outLen, overflow, '\r'); break;
            case 't':  JsonAppendByte(out, outCap, outLen, overflow, '\t'); break;
            case 'u': {
                uint32_t u1 = 0;
                if (!JsonParseHex4(r, &u1)) {
                    AppPrintError("MTC trusted subtree: invalid \\u escape at offset %u (line %u, col %u)\n",
                        escPos, escLine, escCol);
                    return false;
                }
                if (u1 == 0) {
                    AppPrintError("MTC trusted subtree: NUL character escape at offset %u (line %u, col %u)\n",
                        escPos, escLine, escCol);
                    return false;
                }
                uint32_t cp = u1;
                if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                    uint32_t u2 = 0;
                    if (r->pos + 1u >= r->len || r->buf[r->pos] != '\\' || r->buf[r->pos + 1u] != 'u') {
                        AppPrintError("MTC trusted subtree: unpaired high surrogate at offset %u (line %u, col %u)\n",
                            escPos, escLine, escCol);
                        return false;
                    }
                    (void)JsonAdvance(r);
                    (void)JsonAdvance(r);
                    if (!JsonParseHex4(r, &u2) || u2 < 0xDC00u || u2 > 0xDFFFu) {
                        AppPrintError("MTC trusted subtree: invalid low surrogate at offset %u (line %u, col %u)\n",
                            escPos, escLine, escCol);
                        return false;
                    }
                    cp = 0x10000u + (((u1 - 0xD800u) << 10) | (u2 - 0xDC00u));
                } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                    AppPrintError("MTC trusted subtree: unexpected low surrogate at offset %u (line %u, col %u)\n",
                        escPos, escLine, escCol);
                    return false;
                }
                JsonAppendUtf8(out, outCap, outLen, overflow, cp);
                break;
            }
            default:
                AppPrintError("MTC trusted subtree: invalid escape \\%c at offset %u (line %u, col %u)\n",
                    esc, escPos, escLine, escCol);
                return false;
        }
    }
    AppPrintError("MTC trusted subtree: unterminated string starting at offset %u (line %u, col %u)\n",
        startPos, startLine, startCol);
    return false;
}

static bool JsonParseUint64(MtcJsonReader *r, const char *fieldName, uint64_t *val)
{
    if (r->pos >= r->len) {
        AppPrintError("MTC trusted subtree: unexpected EOF while parsing \"%s\" at offset %u (line %u, col %u)\n",
            fieldName, r->pos, r->line, r->col);
        return false;
    }
    uint32_t startPos = r->pos;
    uint32_t startLine = r->line;
    uint32_t startCol = r->col;
    char first = r->buf[r->pos];
    if (first == '-' || first == '+') {
        AppPrintError("MTC trusted subtree: field \"%s\" must be an unsigned decimal integer at offset %u "
            "(line %u, col %u)\n", fieldName, startPos, startLine, startCol);
        return false;
    }
    if (first < '0' || first > '9') {
        AppPrintError("MTC trusted subtree: field \"%s\" must be a JSON unsigned integer at offset %u "
            "(line %u, col %u)\n", fieldName, startPos, startLine, startCol);
        return false;
    }
    if (first == '0' && r->pos + 1u < r->len &&
        r->buf[r->pos + 1u] >= '0' && r->buf[r->pos + 1u] <= '9') {
        AppPrintError("MTC trusted subtree: illegal leading zero in \"%s\" at offset %u (line %u, col %u)\n",
            fieldName, startPos, startLine, startCol);
        return false;
    }
    uint64_t acc = 0;
    while (r->pos < r->len && r->buf[r->pos] >= '0' && r->buf[r->pos] <= '9') {
        uint64_t digit = (uint64_t)(r->buf[r->pos] - '0');
        if (acc > (UINT64_MAX - digit) / 10u) {
            AppPrintError("MTC trusted subtree: integer overflow in \"%s\" at offset %u (line %u, col %u)\n",
                fieldName, startPos, startLine, startCol);
            return false;
        }
        acc = acc * 10u + digit;
        (void)JsonAdvance(r);
    }
    if (r->pos < r->len) {
        char next = r->buf[r->pos];
        if (next == '.' || next == 'e' || next == 'E') {
            AppPrintError("MTC trusted subtree: field \"%s\" must be an integer without fraction or exponent "
                "at offset %u (line %u, col %u)\n", fieldName, r->pos, r->line, r->col);
            return false;
        }
        if (!JsonIsWs(next) && next != ',' && next != '}') {
            AppPrintError("MTC trusted subtree: invalid character '%c' after \"%s\" at offset %u (line %u, col %u)\n",
                next, fieldName, r->pos, r->line, r->col);
            return false;
        }
    }
    *val = acc;
    return true;
}

/* Decode log_id = ca_id || 0x00 || base128(log_number) into (caIdOut, logNumberOut). */
static bool ParseLogIdOid(const uint8_t *logId, uint32_t logIdLen,
    uint8_t *caIdOut, uint32_t *caIdOutLen, uint16_t *logNumberOut)
{
    uint32_t prevStart = 0;
    uint32_t lastStart = 0;
    uint32_t compCount = 0;
    uint32_t off = 0;
    while (off < logIdLen) {
        uint32_t start = off;
        if (logId[off] == 0x80u) {
            return false;
        }
        bool ended = false;
        while (off < logIdLen) {
            if ((logId[off++] & 0x80u) == 0) {
                ended = true;
                break;
            }
        }
        if (!ended) {
            return false;
        }
        prevStart = lastStart;
        lastStart = start;
        compCount++;
    }
    if (compCount < 3u || lastStart != prevStart + 1u || logId[prevStart] != 0x00u ||
        prevStart == 0 || prevStart > APP_MTC_MAX_CA_ID_LEN) {
        return false;
    }
    uint64_t val = 0;
    for (uint32_t i = lastStart; i < logIdLen; i++) {
        if (val > (UINT64_MAX >> 7)) {
            return false;
        }
        val = (val << 7) | (logId[i] & 0x7Fu);
    }
    if (val == 0 || val > UINT16_MAX) {
        return false;
    }
    if (caIdOut != NULL) {
        if (caIdOutLen == NULL || *caIdOutLen < prevStart) {
            return false;
        }
        (void)memcpy(caIdOut, logId, prevStart);
        *caIdOutLen = prevStart;
    }
    *logNumberOut = (uint16_t)val;
    return true;
}

typedef struct {
    bool hasCaIdHex;
    bool hasLogIdHex;
    bool hasLogNumber;
    bool hasStart;
    bool hasEnd;
    bool hasRootHashHex;
    char caIdHex[APP_MTC_JSON_HEX_MAX_LEN];
    uint32_t caIdHexLen;
    char logIdHex[APP_MTC_JSON_HEX_MAX_LEN];
    uint32_t logIdHexLen;
    char rootHashHex[APP_MTC_JSON_HEX_MAX_LEN];
    uint32_t rootHashHexLen;
    uint64_t logNumber;
    uint64_t start;
    uint64_t end;
} MtcSubtreeJson;

static bool ParseSubtreeJsonField(MtcJsonReader *r, const char *key, uint32_t keyPos,
    uint32_t keyLine, uint32_t keyCol, MtcSubtreeJson *out)
{
    bool overflow = false;
    if (strcmp(key, "ca_id_hex") == 0) {
        if (out->hasCaIdHex) {
            AppPrintError("MTC trusted subtree: duplicate field \"ca_id_hex\" at offset %u (line %u, col %u)\n",
                keyPos, keyLine, keyCol);
            return false;
        }
        if (!JsonParseString(r, "ca_id_hex", out->caIdHex, sizeof(out->caIdHex), &out->caIdHexLen, &overflow)) {
            return false;
        }
        if (overflow) {
            AppPrintError("MTC trusted subtree: field \"ca_id_hex\" exceeds maximum hex length\n");
            return false;
        }
        out->hasCaIdHex = true;
        return true;
    }
    if (strcmp(key, "log_id_hex") == 0) {
        if (out->hasLogIdHex) {
            AppPrintError("MTC trusted subtree: duplicate field \"log_id_hex\" at offset %u (line %u, col %u)\n",
                keyPos, keyLine, keyCol);
            return false;
        }
        if (!JsonParseString(r, "log_id_hex", out->logIdHex, sizeof(out->logIdHex), &out->logIdHexLen, &overflow)) {
            return false;
        }
        if (overflow) {
            AppPrintError("MTC trusted subtree: field \"log_id_hex\" exceeds maximum hex length\n");
            return false;
        }
        out->hasLogIdHex = true;
        return true;
    }
    if (strcmp(key, "root_hash_hex") == 0) {
        if (out->hasRootHashHex) {
            AppPrintError("MTC trusted subtree: duplicate field \"root_hash_hex\" at offset %u (line %u, col %u)\n",
                keyPos, keyLine, keyCol);
            return false;
        }
        if (!JsonParseString(r, "root_hash_hex", out->rootHashHex, sizeof(out->rootHashHex),
                &out->rootHashHexLen, &overflow)) {
            return false;
        }
        if (overflow) {
            AppPrintError("MTC trusted subtree: field \"root_hash_hex\" exceeds maximum hex length\n");
            return false;
        }
        out->hasRootHashHex = true;
        return true;
    }
    if (strcmp(key, "log_number") == 0) {
        if (out->hasLogNumber) {
            AppPrintError("MTC trusted subtree: duplicate field \"log_number\" at offset %u (line %u, col %u)\n",
                keyPos, keyLine, keyCol);
            return false;
        }
        if (!JsonParseUint64(r, "log_number", &out->logNumber)) {
            return false;
        }
        out->hasLogNumber = true;
        return true;
    }
    if (strcmp(key, "start") == 0) {
        if (out->hasStart) {
            AppPrintError("MTC trusted subtree: duplicate field \"start\" at offset %u (line %u, col %u)\n",
                keyPos, keyLine, keyCol);
            return false;
        }
        if (!JsonParseUint64(r, "start", &out->start)) {
            return false;
        }
        out->hasStart = true;
        return true;
    }
    if (strcmp(key, "end") == 0) {
        if (out->hasEnd) {
            AppPrintError("MTC trusted subtree: duplicate field \"end\" at offset %u (line %u, col %u)\n",
                keyPos, keyLine, keyCol);
            return false;
        }
        if (!JsonParseUint64(r, "end", &out->end)) {
            return false;
        }
        out->hasEnd = true;
        return true;
    }
    AppPrintError("MTC trusted subtree: unknown field \"%s\" at offset %u (line %u, col %u)\n",
        key, keyPos, keyLine, keyCol);
    return false;
}

static bool ParseSubtreeJsonObject(const char *buf, uint32_t len, MtcSubtreeJson *out)
{
    (void)memset(out, 0, sizeof(*out));
    MtcJsonReader r = {buf, len, 0, 1u, 1u};
    JsonSkipWs(&r);
    if (r.pos >= r.len || r.buf[r.pos] != '{') {
        AppPrintError("MTC trusted subtree: expected JSON object '{' at offset %u (line %u, col %u)\n",
            r.pos, r.line, r.col);
        return false;
    }
    (void)JsonAdvance(&r);
    JsonSkipWs(&r);
    if (r.pos < r.len && r.buf[r.pos] == '}') {
        (void)JsonAdvance(&r);
    } else {
        for (;;) {
            uint32_t keyPos = r.pos;
            uint32_t keyLine = r.line;
            uint32_t keyCol = r.col;
            char key[APP_MTC_JSON_KEY_MAX_LEN];
            uint32_t keyLen = 0;
            bool keyOverflow = false;
            if (!JsonParseString(&r, NULL, key, sizeof(key), &keyLen, &keyOverflow)) {
                return false;
            }
            if (keyOverflow || keyLen == 0) {
                AppPrintError("MTC trusted subtree: invalid field name at offset %u (line %u, col %u)\n",
                    keyPos, keyLine, keyCol);
                return false;
            }
            JsonSkipWs(&r);
            if (r.pos >= r.len || r.buf[r.pos] != ':') {
                AppPrintError("MTC trusted subtree: expected ':' after field \"%s\" at offset %u (line %u, col %u)\n",
                    key, r.pos, r.line, r.col);
                return false;
            }
            (void)JsonAdvance(&r);
            JsonSkipWs(&r);
            if (!ParseSubtreeJsonField(&r, key, keyPos, keyLine, keyCol, out)) {
                return false;
            }
            JsonSkipWs(&r);
            if (r.pos >= r.len) {
                AppPrintError("MTC trusted subtree: unterminated JSON object at offset %u (line %u, col %u)\n",
                    r.pos, r.line, r.col);
                return false;
            }
            if (r.buf[r.pos] == ',') {
                (void)JsonAdvance(&r);
                JsonSkipWs(&r);
                if (r.pos >= r.len || r.buf[r.pos] != '"') {
                    AppPrintError("MTC trusted subtree: expected field name after ',' at offset %u (line %u, col %u)\n",
                        r.pos, r.line, r.col);
                    return false;
                }
                continue;
            }
            if (r.buf[r.pos] == '}') {
                (void)JsonAdvance(&r);
                break;
            }
            AppPrintError("MTC trusted subtree: expected ',' or '}' at offset %u (line %u, col %u)\n",
                r.pos, r.line, r.col);
            return false;
        }
    }

    JsonSkipWs(&r);
    if (r.pos != r.len) {
        AppPrintError("MTC trusted subtree: unexpected trailing data at offset %u (line %u, col %u)\n",
            r.pos, r.line, r.col);
        return false;
    }
    return true;
}

typedef struct {
    uint8_t id[APP_MTC_MAX_CA_ID_LEN];
    uint32_t idLen;
} AppMtcRegisteredCa;

static bool AppMtcHasRegisteredCaId(const AppMtcRegisteredCa *registeredCas, uint32_t registeredCaCount,
    const uint8_t *caId, uint32_t caIdLen)
{
    if (registeredCas == NULL || caId == NULL || caIdLen == 0) {
        return false;
    }
    for (uint32_t i = 0; i < registeredCaCount; i++) {
        if (registeredCas[i].idLen == caIdLen && memcmp(registeredCas[i].id, caId, caIdLen) == 0) {
            return true;
        }
    }
    return false;
}

/* Trusted subtree JSON schema:
 *   Required: "start" (u64), "end" (u64, start < end < 2^48), "root_hash_hex" (hex string matching CA digest length).
 *   Identity: at least one of "log_number" (1..65535) or "log_id_hex" (canonical ca_id||0x00||log_number);
 *             "ca_id_hex" (optional canonical 1..32B CA ID) is required together with "log_number" when no CA was
 *             previously registered via --mtc_ca_pubkey or --mtc_ca_id.
 *   All present identity fields must agree with each other and with any already-registered CA. */
static int32_t AddTrustedSubtreeFromJson(HITLS_MTC_TrustStore *store, bool *hasMtcCa,
    const AppMtcRegisteredCa *registeredCas, uint32_t registeredCaCount,
    const uint8_t *selectedCaId, uint32_t selectedCaIdLen, uint32_t expectedHashLen, const char *jsonFile)
{
    uint8_t *fileData = NULL;
    uint32_t fileLen = 0;
    int32_t ret = BSL_SAL_ReadFile(jsonFile, &fileData, &fileLen);
    if (ret != BSL_SUCCESS || fileData == NULL) {
        BSL_SAL_FREE(fileData);
        AppPrintError("MTC trusted subtree: failed to read %s\n", jsonFile);
        return HITLS_APP_ERR_LOAD_CA;
    }
    if (fileLen == 0) {
        BSL_SAL_FREE(fileData);
        AppPrintError("MTC trusted subtree: empty JSON file %s\n", jsonFile);
        return HITLS_APP_INVALID_ARG;
    }
    if (fileLen > APP_MTC_MAX_SUBTREE_JSON_LEN) {
        BSL_SAL_FREE(fileData);
        AppPrintError("MTC trusted subtree: JSON file %s exceeds maximum size\n", jsonFile);
        return HITLS_APP_INVALID_ARG;
    }
    void *nulPos = memchr(fileData, '\0', fileLen);
    if (nulPos != NULL) {
        size_t nulOff = (size_t)((const uint8_t *)nulPos - fileData);
        BSL_SAL_FREE(fileData);
        AppPrintError("MTC trusted subtree: embedded NUL byte at offset %zu\n", nulOff);
        return HITLS_APP_INVALID_ARG;
    }

    MtcSubtreeJson parsed;
    bool ok = ParseSubtreeJsonObject((const char *)fileData, fileLen, &parsed);
    BSL_SAL_FREE(fileData);
    if (!ok) {
        return HITLS_APP_INVALID_ARG;
    }

    if (!parsed.hasStart) {
        AppPrintError("MTC trusted subtree: missing required field \"start\"\n");
        return HITLS_APP_INVALID_ARG;
    }
    if (!parsed.hasEnd) {
        AppPrintError("MTC trusted subtree: missing required field \"end\"\n");
        return HITLS_APP_INVALID_ARG;
    }
    if (!parsed.hasRootHashHex) {
        AppPrintError("MTC trusted subtree: missing required field \"root_hash_hex\"\n");
        return HITLS_APP_INVALID_ARG;
    }
    if (parsed.start >= parsed.end || parsed.end >= APP_MTC_SUBTREE_END_LIMIT) {
        AppPrintError("MTC trusted subtree: invalid \"start\"/\"end\" range (require start < end < 2^48)\n");
        return HITLS_APP_INVALID_ARG;
    }

    uint8_t caIdBuf[APP_MTC_MAX_CA_ID_LEN];
    uint32_t caIdLen = 0;
    if (parsed.hasCaIdHex) {
        caIdLen = sizeof(caIdBuf);
        ret = DecodeHexSlice(parsed.caIdHex, parsed.caIdHexLen, caIdBuf, &caIdLen);
        if (ret != HITLS_APP_SUCCESS || caIdLen == 0 || !AppMtcIsCanonicalOid(caIdBuf, caIdLen)) {
            AppPrintError("MTC trusted subtree: invalid field \"ca_id_hex\"\n");
            return HITLS_APP_INVALID_ARG;
        }
    }

    uint8_t derivedCaId[APP_MTC_MAX_CA_ID_LEN];
    uint32_t derivedCaIdLen = sizeof(derivedCaId);
    uint16_t derivedLogNum = 0;
    if (parsed.hasLogIdHex) {
        uint8_t logIdBuf[APP_MTC_MAX_LOG_ID_LEN];
        uint32_t logIdLen = sizeof(logIdBuf);
        ret = DecodeHexSlice(parsed.logIdHex, parsed.logIdHexLen, logIdBuf, &logIdLen);
        if (ret != HITLS_APP_SUCCESS ||
            !ParseLogIdOid(logIdBuf, logIdLen, derivedCaId, &derivedCaIdLen, &derivedLogNum)) {
            AppPrintError("MTC trusted subtree: invalid field \"log_id_hex\"\n");
            return HITLS_APP_INVALID_ARG;
        }
    }

    if (parsed.hasLogNumber && (parsed.logNumber == 0 || parsed.logNumber > UINT16_MAX)) {
        AppPrintError("MTC trusted subtree: field \"log_number\" out of range (require 1..65535)\n");
        return HITLS_APP_INVALID_ARG;
    }
    if (!parsed.hasLogNumber && !parsed.hasLogIdHex) {
        AppPrintError("MTC trusted subtree: require \"log_number\" (1..65535) or \"log_id_hex\"\n");
        return HITLS_APP_INVALID_ARG;
    }
    if (parsed.hasLogNumber && parsed.hasLogIdHex && parsed.logNumber != (uint64_t)derivedLogNum) {
        AppPrintError("MTC trusted subtree: \"log_number\" conflicts with \"log_id_hex\"\n");
        return HITLS_APP_INVALID_ARG;
    }
    if (parsed.hasCaIdHex && parsed.hasLogIdHex &&
        (caIdLen != derivedCaIdLen || memcmp(caIdBuf, derivedCaId, caIdLen) != 0)) {
        AppPrintError("MTC trusted subtree: \"ca_id_hex\" conflicts with \"log_id_hex\"\n");
        return HITLS_APP_INVALID_ARG;
    }

    uint16_t effectiveLogNum = parsed.hasLogNumber ? (uint16_t)parsed.logNumber : derivedLogNum;
    if (caIdLen == 0 && parsed.hasLogIdHex) {
        (void)memcpy(caIdBuf, derivedCaId, derivedCaIdLen);
        caIdLen = derivedCaIdLen;
    }
    if (caIdLen == 0 && *hasMtcCa && selectedCaId != NULL && selectedCaIdLen > 0) {
        (void)memcpy(caIdBuf, selectedCaId, selectedCaIdLen);
        caIdLen = selectedCaIdLen;
    }

    if (*hasMtcCa && caIdLen > 0) {
        if (selectedCaId != NULL && selectedCaIdLen > 0) {
            if (caIdLen != selectedCaIdLen || memcmp(caIdBuf, selectedCaId, caIdLen) != 0) {
                AppPrintError("MTC trusted subtree: \"%s\" does not match registered MTC CA\n",
                    parsed.hasCaIdHex ? "ca_id_hex" : "log_id_hex");
                return HITLS_APP_INVALID_ARG;
            }
        } else if (!AppMtcHasRegisteredCaId(registeredCas, registeredCaCount, caIdBuf, caIdLen)) {
            AppPrintError("MTC trusted subtree: \"%s\" does not match any registered MTC CA\n",
                parsed.hasCaIdHex ? "ca_id_hex" : "log_id_hex");
            return HITLS_APP_INVALID_ARG;
        }
    }

    uint8_t rootHash[APP_MTC_MAX_HASH_LEN];
    uint32_t rootHashLen = sizeof(rootHash);
    if (DecodeHexSlice(parsed.rootHashHex, parsed.rootHashHexLen, rootHash, &rootHashLen) != HITLS_APP_SUCCESS) {
        AppPrintError("MTC trusted subtree: invalid field \"root_hash_hex\"\n");
        return HITLS_APP_INVALID_ARG;
    }
    uint32_t digestLen = (expectedHashLen > 0) ? expectedHashLen : APP_MTC_SHA256_DIGEST_LEN;
    if (rootHashLen != digestLen) {
        AppPrintError("MTC trusted subtree: field \"root_hash_hex\" length (%u bytes) does not match "
            "CA digest length (%u bytes)\n", rootHashLen, digestLen);
        return HITLS_APP_INVALID_ARG;
    }

    if (!(*hasMtcCa)) {
        if (caIdLen == 0) {
            AppPrintError("MTC trusted subtree: CA ID required via --mtc_ca_id, --mtc_ca_pubkey, "
                "\"ca_id_hex\", or \"log_id_hex\"\n");
            return HITLS_APP_INVALID_ARG;
        }
        ret = HITLS_MTC_TrustStoreAddCa(store, caIdBuf, caIdLen, CRYPT_MD_SHA256, NULL, 0, 0);
        if (ret != HITLS_PKI_SUCCESS) {
            AppPrintError("MTC trusted subtree: failed to register CA from \"ca_id_hex\"/\"log_id_hex\" (0x%x)\n",
                ret);
            return ret;
        }
        *hasMtcCa = true;
    }

    if (caIdLen == 0) {
        AppPrintError("MTC trusted subtree: CA ID required via --mtc_ca_id, \"ca_id_hex\", or \"log_id_hex\" "
            "when multiple MTC CAs are loaded\n");
        return HITLS_APP_INVALID_ARG;
    }

    ret = HITLS_MTC_TrustStoreAddTrustedSubtree(store, caIdBuf, caIdLen,
        effectiveLogNum, parsed.start, parsed.end, rootHash, rootHashLen);
    if (ret != HITLS_PKI_SUCCESS) {
        AppPrintError("MTC trusted subtree: invalid subtree parameters (\"start\"/\"end\"/\"root_hash_hex\") (0x%x)\n",
            ret);
        return ret;
    }
    return HITLS_APP_SUCCESS;
}

int32_t ConfigureMtcClient(HITLS_Config *config, const char *caFile, const char *certFile, const char *keyFile,
    const char *caIdHex, const char *trustedSubtreeFile)
{
    if (config == NULL) {
        AppPrintError("MTC client: config is required\n");
        return HITLS_APP_INVALID_ARG;
    }

    int32_t ret = HITLS_APP_SUCCESS;
    HITLS_MTC_TrustStore *store = NULL;
    HITLS_Config *loadCfg = NULL;
    HITLS_Ctx *stageTlsCtx = NULL;
    HITLS_Config *commitCfg = NULL;
    CERT_MgrCtx *oldMgr = NULL;
    HITLS_CERT_X509 *stagedCert = NULL;
    HITLS_CERT_Key *stagedKey = NULL;
    HITLS_CERT_X509 *existingCert = NULL;
    HITLS_CERT_Key *existingKey = NULL;
    uint8_t *caRaw = NULL;
    uint32_t caRawLen = 0;
    HITLS_X509_List *caCertList = NULL;
    HITLS_X509_Cert **x509Cas = NULL;
    uint32_t x509CaCount = 0;
    AppMtcRegisteredCa *registeredCas = NULL;
    uint32_t registeredCaCount = 0;
    AppMtcRegisteredCa singleRegisteredCa = {{0}, 0};
    const AppMtcRegisteredCa *registeredCaView = NULL;
    uint32_t mtcCaCount = 0;
    bool hasMtcCa = false;
    bool hasCliCaId = false;
    bool matchedCliCaId = false;
    bool needStore = (caIdHex != NULL) || (trustedSubtreeFile != NULL);
    uint8_t cliCaIdBuf[APP_MTC_MAX_CA_ID_LEN] = {0};
    uint32_t cliCaIdLen = 0;
    uint8_t selectedCaId[APP_MTC_MAX_CA_ID_LEN] = {0};
    uint32_t selectedCaIdLen = 0;
    uint32_t registeredHashLen = APP_MTC_SHA256_DIGEST_LEN;

    /* Stage 1: Parse and validate --mtc_ca_id, entire CA input, and trusted subtree before mutating config. */
    if (caIdHex != NULL) {
        size_t hexLen = strlen(caIdHex);
        cliCaIdLen = sizeof(cliCaIdBuf);
        if (hexLen == 0 || (hexLen % 2u) != 0 || hexLen > sizeof(cliCaIdBuf) * 2u ||
            HITLS_APP_HexToBytes(caIdHex, cliCaIdBuf, &cliCaIdLen) != HITLS_APP_SUCCESS || cliCaIdLen == 0) {
            AppPrintError("MTC client: invalid --mtc_ca_id (expected even-length hex of 1..32 bytes)\n");
            ret = HITLS_APP_INVALID_ARG;
            goto CLEANUP;
        }
        hasCliCaId = true;
    }

    if (caFile != NULL) {
        ret = BSL_SAL_ReadFile(caFile, &caRaw, &caRawLen);
        if (ret != BSL_SUCCESS || caRaw == NULL || caRawLen == 0) {
            AppPrintError("MTC client: failed to load CA certificate or pubkey %s (0x%x)\n", caFile, ret);
            ret = (ret != BSL_SUCCESS) ? ret : HITLS_APP_LOAD_CERT_FAIL;
            goto CLEANUP;
        }
        bool hasCertPem = (AppMtcMemFind(caRaw, caRawLen, "-----BEGIN CERTIFICATE-----") != NULL);
        BSL_Buffer caEncode = {caRaw, caRawLen};

        if (hasCertPem) {
            ret = HITLS_X509_ProviderCertParseBundleBuff(LIBCTX_FROM_CONFIG(config), ATTRIBUTE_FROM_CONFIG(config),
                "PEM", &caEncode, &caCertList);
            BSL_SAL_FREE(caRaw);
            if (ret != HITLS_PKI_SUCCESS || caCertList == NULL || BSL_LIST_COUNT(caCertList) == 0) {
                AppPrintError("MTC client: failed to load CA certificate %s (0x%x)\n", caFile, ret);
                ret = (ret != HITLS_PKI_SUCCESS) ? ret : HITLS_APP_LOAD_CERT_FAIL;
                goto CLEANUP;
            }
            uint32_t totalCertCount = (uint32_t)BSL_LIST_COUNT(caCertList);
            x509Cas = (HITLS_X509_Cert **)BSL_SAL_Calloc(totalCertCount, sizeof(HITLS_X509_Cert *));
            registeredCas = (AppMtcRegisteredCa *)BSL_SAL_Calloc(totalCertCount, sizeof(AppMtcRegisteredCa));
            if (x509Cas == NULL || registeredCas == NULL) {
                ret = HITLS_MEMALLOC_FAIL;
                goto CLEANUP;
            }
            registeredCaView = registeredCas;
            for (BslListNode *node = BSL_LIST_FirstNode(caCertList); node != NULL;
                 node = BSL_LIST_GetNextNode(caCertList, node)) {
                HITLS_X509_Cert *caCert = (HITLS_X509_Cert *)BSL_LIST_GetData(node);
                bool isMtcCa = false;
                uint8_t certCaId[APP_MTC_MAX_CA_ID_LEN] = {0};
                uint32_t certCaIdLen = 0;
                ret = ClassifyMtcCaCert(caCert, &isMtcCa, certCaId, sizeof(certCaId), &certCaIdLen);
                if (ret != HITLS_APP_SUCCESS) {
                    AppPrintError("MTC client: failed to inspect CA certificate %s (0x%x)\n", caFile, ret);
                    goto CLEANUP;
                }
                if (isMtcCa) {
                    if (store == NULL) {
                        store = HITLS_MTC_TrustStoreNew();
                        if (store == NULL) {
                            ret = HITLS_MEMALLOC_FAIL;
                            goto CLEANUP;
                        }
                    }
                    ret = HITLS_MTC_TrustStoreAddCaCert(store, caCert);
                    if (ret != HITLS_PKI_SUCCESS) {
                        AppPrintError("MTC client: invalid MTC CA certificate %s (0x%x)\n", caFile, ret);
                        goto CLEANUP;
                    }
                    if (hasCliCaId && certCaIdLen == cliCaIdLen &&
                        memcmp(certCaId, cliCaIdBuf, cliCaIdLen) == 0) {
                        matchedCliCaId = true;
                    }
                    if (certCaIdLen > 0 &&
                        !AppMtcHasRegisteredCaId(registeredCas, registeredCaCount, certCaId, certCaIdLen)) {
                        if (registeredCaCount < totalCertCount) {
                            (void)memcpy(registeredCas[registeredCaCount].id, certCaId, certCaIdLen);
                            registeredCas[registeredCaCount].idLen = certCaIdLen;
                            registeredCaCount++;
                        }
                        if (mtcCaCount == 0) {
                            (void)memcpy(selectedCaId, certCaId, certCaIdLen);
                            selectedCaIdLen = certCaIdLen;
                        } else {
                            selectedCaIdLen = 0;
                        }
                        mtcCaCount++;
                    }
                    hasMtcCa = true;
                    needStore = true;
                } else {
                    x509Cas[x509CaCount++] = caCert;
                }
            }
        } else {
            /* Raw PEM cosigner public key: requires --mtc_ca_id */
            CRYPT_EAL_PkeyCtx *cosignerKey = NULL;
            if (LIBCTX_FROM_CONFIG(config) != NULL || ATTRIBUTE_FROM_CONFIG(config) != NULL) {
                ret = CRYPT_EAL_ProviderDecodeBuffKey(LIBCTX_FROM_CONFIG(config), ATTRIBUTE_FROM_CONFIG(config),
                    BSL_CID_UNKNOWN, "PEM", "PUBKEY_SUBKEY", &caEncode, NULL, &cosignerKey);
            } else {
                ret = CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_PEM, CRYPT_PUBKEY_SUBKEY, &caEncode, NULL, 0, &cosignerKey);
            }
            BSL_SAL_FREE(caRaw);
            if (ret != CRYPT_SUCCESS) {
                AppPrintError("MTC client: failed to load CA certificate or pubkey %s (0x%x)\n", caFile, ret);
                goto CLEANUP;
            }
            if (!hasCliCaId) {
                CRYPT_EAL_PkeyFreeCtx(cosignerKey);
                AppPrintError("MTC client: --mtc_ca_id (hex relative-OID, 1..32 bytes) is required with raw pubkey\n");
                ret = HITLS_APP_INVALID_ARG;
                goto CLEANUP;
            }
            store = HITLS_MTC_TrustStoreNew();
            if (store == NULL) {
                CRYPT_EAL_PkeyFreeCtx(cosignerKey);
                ret = HITLS_MEMALLOC_FAIL;
                goto CLEANUP;
            }
            ret = HITLS_MTC_TrustStoreAddCa(store, cliCaIdBuf, cliCaIdLen, CRYPT_MD_SHA256, cosignerKey, 0, 0);
            CRYPT_EAL_PkeyFreeCtx(cosignerKey);
            if (ret != HITLS_PKI_SUCCESS) {
                AppPrintError("MTC client: failed to add CA key with --mtc_ca_id (0x%x)\n", ret);
                goto CLEANUP;
            }
            (void)memcpy(selectedCaId, cliCaIdBuf, cliCaIdLen);
            selectedCaIdLen = cliCaIdLen;
            (void)memcpy(singleRegisteredCa.id, cliCaIdBuf, cliCaIdLen);
            singleRegisteredCa.idLen = cliCaIdLen;
            registeredCaView = &singleRegisteredCa;
            registeredCaCount = 1u;
            matchedCliCaId = true;
            hasMtcCa = true;
            needStore = true;
        }
    }

    if (hasCliCaId) {
        if (hasMtcCa) {
            if (!matchedCliCaId) {
                AppPrintError("MTC client: --mtc_ca_id does not match MTC CA certificate\n");
                ret = HITLS_APP_INVALID_ARG;
                goto CLEANUP;
            }
            (void)memcpy(selectedCaId, cliCaIdBuf, cliCaIdLen);
            selectedCaIdLen = cliCaIdLen;
        } else {
            if (store == NULL) {
                store = HITLS_MTC_TrustStoreNew();
                if (store == NULL) {
                    ret = HITLS_MEMALLOC_FAIL;
                    goto CLEANUP;
                }
            }
            ret = HITLS_MTC_TrustStoreAddCa(store, cliCaIdBuf, cliCaIdLen, CRYPT_MD_SHA256, NULL, 0, 0);
            if (ret != HITLS_PKI_SUCCESS) {
                AppPrintError("MTC client: failed to register --mtc_ca_id (0x%x)\n", ret);
                goto CLEANUP;
            }
            (void)memcpy(selectedCaId, cliCaIdBuf, cliCaIdLen);
            selectedCaIdLen = cliCaIdLen;
            (void)memcpy(singleRegisteredCa.id, cliCaIdBuf, cliCaIdLen);
            singleRegisteredCa.idLen = cliCaIdLen;
            registeredCaView = &singleRegisteredCa;
            registeredCaCount = 1u;
            hasMtcCa = true;
            needStore = true;
        }
    }

    if (trustedSubtreeFile != NULL) {
        if (store == NULL) {
            store = HITLS_MTC_TrustStoreNew();
            if (store == NULL) {
                ret = HITLS_MEMALLOC_FAIL;
                goto CLEANUP;
            }
        }
        ret = AddTrustedSubtreeFromJson(store, &hasMtcCa, registeredCaView, registeredCaCount,
            selectedCaId, selectedCaIdLen, registeredHashLen, trustedSubtreeFile);
        if (ret != HITLS_APP_SUCCESS) {
            goto CLEANUP;
        }
        needStore = true;
    }

    /* Stage 2: Load and validate optional client cert/key once on a scratch config inheriting caller settings. */
    if (certFile != NULL || keyFile != NULL) {
        existingCert = (certFile == NULL) ? HITLS_CFG_GetCertificate(config) : NULL;
        existingKey = (keyFile == NULL) ? HITLS_CFG_GetPrivateKey(config) : NULL;
        loadCfg = CreateMtcStageConfig(config);
        if (loadCfg == NULL) {
            ret = HITLS_MEMALLOC_FAIL;
            goto CLEANUP;
        }
        if (existingCert != NULL) {
            ret = HITLS_CFG_SetCertificate(loadCfg, existingCert, true);
            if (ret != HITLS_SUCCESS) {
                AppPrintError("MTC client: failed to stage existing cert for key validation (0x%x)\n", ret);
                goto CLEANUP;
            }
        }
        if (certFile != NULL) {
            ret = HITLS_CFG_LoadCertFile(loadCfg, certFile, TLS_PARSE_FORMAT_PEM);
            if (ret != HITLS_SUCCESS) {
                AppPrintError("MTC client: failed to load cert: %s (0x%x)\n", certFile, ret);
                goto CLEANUP;
            }
            stagedCert = HITLS_CFG_GetCertificate(loadCfg);
        }
        if (existingKey != NULL) {
            ret = HITLS_CFG_SetPrivateKey(loadCfg, existingKey, true);
            if (ret != HITLS_SUCCESS) {
                AppPrintError("MTC client: cert %s does not match active private key (0x%x)\n", certFile, ret);
                goto CLEANUP;
            }
        }
        if (keyFile != NULL) {
            ret = HITLS_CFG_LoadKeyFile(loadCfg, keyFile, TLS_PARSE_FORMAT_PEM);
            if (ret != HITLS_SUCCESS) {
                AppPrintError("MTC client: failed to load key: %s (0x%x)\n", keyFile, ret);
                goto CLEANUP;
            }
            stagedKey = HITLS_CFG_GetPrivateKey(loadCfg);
        }
        if ((certFile != NULL || existingCert != NULL) && (keyFile != NULL || existingKey != NULL)) {
            ret = HITLS_CFG_CheckPrivateKey(loadCfg);
            if (ret != HITLS_SUCCESS) {
                AppPrintError("MTC client: cert and key do not match (0x%x)\n", ret);
                goto CLEANUP;
            }
        }
    }

    /* Stage 3: Apply all mutations to an isolated clone of config->certMgrCtx, then publish atomically. */
    stageTlsCtx = HITLS_New(config);
    if (stageTlsCtx == NULL) {
        AppPrintError("MTC client: failed to stage TLS config for atomic commit\n");
        ret = HITLS_MEMALLOC_FAIL;
        goto CLEANUP;
    }
    commitCfg = &stageTlsCtx->config.tlsConfig;

    ret = HITLS_CFG_SetMtcSupport(commitCfg, true);
    if (ret != HITLS_SUCCESS) {
        AppPrintError("MTC client: failed to enable MTC support: 0x%x\n", ret);
        goto CLEANUP;
    }

    if (stagedCert != NULL) {
        ret = HITLS_CFG_SetCertificate(commitCfg, stagedCert, true);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("MTC client: failed to attach cert: %s (0x%x)\n", certFile, ret);
            goto CLEANUP;
        }
    }
    if (stagedKey != NULL) {
        ret = HITLS_CFG_SetPrivateKey(commitCfg, stagedKey, true);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("MTC client: failed to attach key: %s (0x%x)\n", keyFile, ret);
            goto CLEANUP;
        }
    }
    if ((certFile != NULL || existingCert != NULL) && (keyFile != NULL || existingKey != NULL)) {
        ret = HITLS_CFG_CheckPrivateKey(commitCfg);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("MTC client: cert and key do not match (0x%x)\n", ret);
            goto CLEANUP;
        }
    }

    if (needStore && store != NULL) {
        ret = HITLS_CFG_SetMtcTrustStore(commitCfg, store);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("MTC client: failed to attach MTC trust store: 0x%x\n", ret);
            goto CLEANUP;
        }
    }

    if (x509CaCount > 0) {
#ifdef HITLS_PKI_X509_VFY
        ret = HITLS_X509_StoreCtxDetachStore((HITLS_X509_StoreCtx *)HITLS_CFG_GetCertStore(commitCfg));
        if (ret != HITLS_PKI_SUCCESS) {
            AppPrintError("MTC client: failed to isolate X.509 CA store (0x%x)\n", ret);
            goto CLEANUP;
        }
#endif
        for (uint32_t i = 0; i < x509CaCount; i++) {
            ret = HITLS_CFG_AddCertToStore(commitCfg, x509Cas[i], TLS_CERT_STORE_TYPE_DEFAULT, true);
            if (ret != HITLS_SUCCESS) {
                AppPrintError("MTC client: failed to load X.509 CA %s (0x%x)\n", caFile, ret);
                goto CLEANUP;
            }
        }
    }

    /* Non-failing atomic swap: live config transitions directly from old to new state. */
    oldMgr = config->certMgrCtx;
    config->certMgrCtx = commitCfg->certMgrCtx;
    commitCfg->certMgrCtx = oldMgr;
    config->isMtcSupport = commitCfg->isMtcSupport;

    ret = HITLS_APP_SUCCESS;

CLEANUP:
    HITLS_Free(stageTlsCtx);
    HITLS_CFG_FreeConfig(loadCfg);
    BSL_SAL_FREE(registeredCas);
    BSL_SAL_FREE(x509Cas);
    BSL_LIST_FREE(caCertList, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    BSL_SAL_FREE(caRaw);
    HITLS_MTC_TrustStoreFree(store);
    return ret;
}
#endif /* HITLS_TLS_MTC */

#ifdef HITLS_APP_SM_MODE
int32_t GetHeartBeat(uint8_t *buffer, uint32_t *len)
{
    if (buffer == NULL || len == NULL || *len < APP_HEARTBEAT_LEN) {
        AppPrintError("Invalid buffer or length.\n");
        return HITLS_APP_INVALID_ARG;
    }

    int64_t time = 0;
    int ret = HITLS_APP_GetTime(&time);
    if (ret != HITLS_APP_SUCCESS) {
        AppPrintError("Failed to get time, errCode: 0x%x.\n", ret);
        return ret;
    }
    BSL_Uint64ToByte(time, (uint8_t *)&time);
    const char *heartBeat = HEARTBEAT_STR;
    memcpy(buffer, heartBeat, strlen(heartBeat));
    memcpy(buffer + strlen(heartBeat), &time, sizeof(time));
    *len = APP_HEARTBEAT_LEN;
    return HITLS_APP_SUCCESS;
}

int32_t ParseHeartBeat(uint8_t *buffer, uint32_t len)
{
    if (buffer == NULL || len != APP_HEARTBEAT_LEN) {
        AppPrintError("Invalid buffer or length.\n");
        return HITLS_APP_INVALID_ARG;
    }

    int ret = strncmp((const char *)buffer, HEARTBEAT_STR, strlen(HEARTBEAT_STR));
    if (ret != 0) {
        AppPrintError("Invalid heartbeat string.\n");
        return HITLS_APP_INVALID_ARG;
    }
    int64_t time = 0;
    memcpy(&time, buffer + strlen(HEARTBEAT_STR), sizeof(time));
    time = BSL_ByteToUint64((uint8_t *)&time);
    return HITLS_APP_SUCCESS;
}
#endif
