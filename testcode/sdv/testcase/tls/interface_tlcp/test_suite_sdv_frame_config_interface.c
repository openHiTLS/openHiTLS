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

#include <stdio.h>
#include <pthread.h>
#include <unistd.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <time.h>
#include <stddef.h>
#include <sys/types.h>
#include <regex.h>
#include "bsl_sal.h"
#include "sal_net.h"
#include "hitls.h"
#include "frame_tls.h"
#include "cert_callback.h"
#include "hitls_config.h"
#include "hitls_session.h"
#include "hitls_error.h"
#include "bsl_errno.h"
#include "bsl_uio.h"
#include "frame_io.h"
#include "uio_abstraction.h"
#include "tls.h"
#include "tls_config.h"
#include "logger.h"
#include "process.h"
#include "hs_ctx.h"
#include "hlt.h"
#include "hitls_type.h"
#include "frame_link.h"
#include "session_type.h"
#include "common_func.h"
#include "hitls_func.h"
#include "hitls_cert_type.h"
#include "cert_mgr_ctx.h"
#include "parser_frame_msg.h"
#include "recv_process.h"
#include "simulate_io.h"
#include "rec_wrapper.h"
#include "cipher_suite.h"
#include "alert.h"
#include "conn_init.h"
#include "pack.h"
#include "send_process.h"
#include "cert.h"
#include "hitls_cert_reg.h"
#include "hitls_crypt_type.h"
#include "hs.h"
#include "hs_state_recv.h"
#include "app.h"
#include "record.h"
#include "rec_conn.h"
#include "session.h"
#include "frame_msg.h"
#include "pack_frame_msg.h"
#include "cert_mgr.h"
#include "hs_extensions.h"
#include "hlt_type.h"
#include "sctp_channel.h"
#include "hitls_crypt_init.h"
#include "crypt_default.h"
#include "stub_crypt.h"
#include "hitls_crypt.h"
#include "security.h"
#include "stub_utils.h"
#include "bsl_list.h"
/* END_HEADER */

#define ERROR_HITLS_GROUP 1
#define ERROR_HITLS_SIGNATURE 0xffffu
typedef struct {
    uint16_t version;
    BSL_UIO_TransportType uioType;
    HITLS_Config *config;
    FRAME_LinkObj *client;
    FRAME_LinkObj *server;
    HITLS_Session *clientSession; /* Set the session to the client for session resume. */
} ResumeTestInfo;

static HITLS_Config *GetHitlsConfigViaVersion(int ver)
{
    switch (ver) {
        case TLS1_2:
        case HITLS_VERSION_TLS12:
            return HITLS_CFG_NewTLS12Config();
        case TLS1_3:
        case HITLS_VERSION_TLS13:
            return HITLS_CFG_NewTLS13Config();
        case DTLS1_2:
        case HITLS_VERSION_DTLS12:
            return HITLS_CFG_NewDTLS12Config();
        default:
            return NULL;
    }
}

static int32_t UT_ClientHelloCb(HITLS_Ctx *ctx, int32_t *alert, void *arg)
{
    (void)ctx;
    (void)alert;
    return *(int32_t *)arg;
}

static int32_t UT_CookieGenerateCb(HITLS_Ctx *ctx, uint8_t *cookie, uint32_t *cookie_len)
{
    (void)ctx;
    (void)cookie;
    (void)cookie_len;
    return 0;
}

static int32_t UT_CookieVerifyCb(HITLS_Ctx *ctx, const uint8_t *cookie, uint32_t cookie_len)
{
    (void)ctx;
    (void)cookie;
    (void)cookie_len;
    return 1;
}

/** @
* @test  UT_TLS_CFG_UPREF_FUNC_TC001
* @spec  -
* @title  Invoke the HITLS_CFG_UpRef interface to change the number of config reference times.
* @precon  nan
* @brief    1. Apply for and initialize config.
            2. Invoke the HITLS_CFG_UpRef interface and transfer the config parameter.
            3. Check the number of times the config file is referenced.
* @expect   1. The application is successful.
            2. The invoking is successful.
            3. The number of references is 2.
@ */
/* BEGIN_CASE */
void UT_TLS_CFG_UPREF_FUNC_TC001()
{
    HitlsInit();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_TRUE(HITLS_CFG_UpRef(config) == HITLS_SUCCESS);
    ASSERT_TRUE(config->references.count == 2);
    HITLS_CFG_FreeConfig(config);
    ASSERT_TRUE(config->references.count == 1);
EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */


/** @
* @test UT_TLS_CFG_SET_RESUMPTIONONRENEGOSUPPORT_API_TC001
* @Specifications-
* @title Test the HITLS_CFG_SetResumptionOnRenegoSupport interface for setting ResumptionOnRenegoSupport.
* @preppynan
* @brief HITLS_CFG_Setting negotiation support
* 1. Transfer empty configuration information. Expected result 1 is obtained.
* 2. Transfer non-empty configuration information and support invalid values. Expected result 2 is displayed.
* 3. The input configuration information is not empty and the value can be valid. Expected result 3 is obtained.
* @expect
* 1. Returns HITLS_NULL_INPUT
* 2. HITLS_SUCCES is returned and isResumptionOnRenego is set to true.
* 3. HITLS_SUCCES is returned and isResumptionOnRenego is set to true or false.
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_SET_RESUMPTIONONRENEGOSUPPORT_API_TC001(int tlsVersion)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    bool support = -1;
    ASSERT_TRUE(HITLS_CFG_SetResumptionOnRenegoSupport(config, support) == HITLS_NULL_INPUT);

    switch (tlsVersion) {
        case HITLS_VERSION_TLS12:
            config = HITLS_CFG_NewTLS12Config();
            break;
        case HITLS_VERSION_TLS13:
            config = HITLS_CFG_NewTLS13Config();
            break;
        default:
            config = NULL;
            break;
    }

    ASSERT_TRUE(HITLS_CFG_SetResumptionOnRenegoSupport(config, support) == HITLS_SUCCESS);
    ASSERT_TRUE(config->isResumptionOnRenego == true);

    support = false;
    ASSERT_TRUE(HITLS_CFG_SetResumptionOnRenegoSupport(config, support) == HITLS_SUCCESS);
    ASSERT_TRUE(config->isResumptionOnRenego == false);

EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_SET_GET_NOCLIENTCERTSUPPORT_API_TC001
* @spec  -
* @title Test the HITLS_CFG_SetNoClientCertSupport and HITLS_CFG_GetNoClientVerifySupport interfaces.
* @precon nan
* @brief HITLS_CFG_SetNoClientCertSupport
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer non-empty configuration information and set support to an invalid value. Expected result 2 is obtained.
* 3. Transfer non-empty configuration information and set support to a valid value. Expected result 3 is obtained.
*    HITLS_CFG_GetNoClientCertSupport
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer an empty isSupport pointer. Expected result 1 is obtained.
* 3. Transfer the non-null configuration information and the isSupport pointer is not null. Expected result 3 is
*    obtained.
* @expect 1. Returns HITLS_NULL_INPUT
* 2. HITLS_SUCCES is returned and config->isSupportNoClientCert is true.
* 3. Returns HITLS_SUCCES and config->isSupportNoClientCert is true or false.
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_SET_GET_NOCLIENTCERTSUPPORT_API_TC001(int tlsVersion)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    bool support = -1;
    bool isSupport = -1;
    ASSERT_TRUE(HITLS_CFG_SetNoClientCertSupport(config, support) == HITLS_NULL_INPUT);
    ASSERT_TRUE(HITLS_CFG_GetNoClientCertSupport(config, &isSupport) == HITLS_NULL_INPUT);

    switch (tlsVersion) {
        case HITLS_VERSION_TLS12:
            config = HITLS_CFG_NewTLS12Config();
            break;
        case HITLS_VERSION_TLS13:
            config = HITLS_CFG_NewTLS13Config();
            break;
        default:
            config = NULL;
            break;
    }

    ASSERT_TRUE(HITLS_CFG_GetNoClientCertSupport(config, NULL) == HITLS_NULL_INPUT);

    support = true;
    ASSERT_TRUE(HITLS_CFG_SetNoClientCertSupport(config, support) == HITLS_SUCCESS);

    support = -1;
    ASSERT_TRUE(HITLS_CFG_SetNoClientCertSupport(config, support) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetNoClientCertSupport(config, &isSupport) == HITLS_SUCCESS);
    ASSERT_TRUE(isSupport == true);

    support = false;
    ASSERT_TRUE(HITLS_CFG_SetNoClientCertSupport(config, support) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetNoClientCertSupport(config, &isSupport) == HITLS_SUCCESS);
    ASSERT_TRUE(isSupport == false);
EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test UT_TLS_CFG_SET_GET_CLIENTVERIFYSUPPORT_API_TC001
* @spec -
* @title Test the HITLS_CFG_SetClientVerifySupport and HITLS_CFG_GetClientVerifySupport interfaces.
* @precon nan
* @brief HITLS_CFG_SetClientVerifySupport
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer non-empty configuration information and set support to an invalid value. Expected result 2 is obtained.
* 3. Transfer non-empty configuration information and set support to a valid value. Expected result 3 is obtained.
*    HITLS_CFG_GetClientVerifySupport
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer an empty isSupport pointer. Expected result 1 is obtained.
* 3. Transfer the non-null configuration information and the isSupport pointer is not null. Expected result 3 is
*    obtained.
* @expect
* 1. Returns HITLS_NULL_INPUT
* 2. HITLS_SUCCES is returned, and config->isSupportClientVerify is true and isSupportVerifyNone is false.
* 3. HITLS_SUCCES is returned, and config->isSupportClientVerify is true or false. isSupportVerifyNone and
isSupportVerifyNone are mutually exclusive, but can be false at the same time.
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_SET_GET_CLIENTVERIFYSUPPORT_API_TC001(int tlsVersion)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    bool support = -1;
    bool isSupport = false;
    ASSERT_TRUE(HITLS_CFG_SetClientVerifySupport(config, support) == HITLS_NULL_INPUT);
    ASSERT_TRUE(HITLS_CFG_GetClientVerifySupport(config, &isSupport) == HITLS_NULL_INPUT);

    switch (tlsVersion) {
        case HITLS_VERSION_TLS12:
            config = HITLS_CFG_NewTLS12Config();
            break;
        case HITLS_VERSION_TLS13:
            config = HITLS_CFG_NewTLS13Config();
            break;
        default:
            config = NULL;
            break;
    }

    ASSERT_TRUE(HITLS_CFG_GetClientVerifySupport(config, NULL) == HITLS_NULL_INPUT);

    support = true;
    ASSERT_TRUE(HITLS_CFG_SetClientVerifySupport(config, support) == HITLS_SUCCESS);
    ASSERT_TRUE(config->isSupportVerifyNone == false);

    support = -1;
    ASSERT_TRUE(HITLS_CFG_SetClientVerifySupport(config, support) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetClientVerifySupport(config, &isSupport) == HITLS_SUCCESS);
    ASSERT_TRUE(isSupport == true);

    support = false;
    ASSERT_TRUE(HITLS_CFG_SetClientVerifySupport(config, support) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetClientVerifySupport(config, &isSupport) == HITLS_SUCCESS);
    ASSERT_TRUE(isSupport == false);
EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_SET_TMPDH_API_TC001
* @spec  -
* @title Test the HITLS_CFG_SetTmpDh interface.
* @precon nan
* @brief HITLS_CFG_SetTmpDh
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer non-empty configuration information and leave dhPkey empty. Expected result 1 is obtained.
* 3. Transfer non-empty configuration information and set dhPkey to a non-empty value. Expected result 2 is displayed.
* @expect
* 1. Returns HITLS_NULL_INPUT
* 2. Returns HITLS_SUCCES
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_SET_TMPDH_API_TC001(int tlsVersion, int securityBits, int securityLevel)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    HITLS_CRYPT_Key *dhPkey = NULL;
    switch (tlsVersion) {
        case HITLS_VERSION_TLS12:
            config = HITLS_CFG_NewTLS12Config();
            break;
        case HITLS_VERSION_TLS13:
            config = HITLS_CFG_NewTLS13Config();
            break;
        default:
            config = NULL;
            break;
    }
    dhPkey = HITLS_CRYPT_GenerateDhKeyBySecbits(LIBCTX_FROM_CONFIG(config), ATTRIBUTE_FROM_CONFIG(config), config,
                                                securityBits);
    ASSERT_TRUE(HITLS_CFG_SetTmpDh(NULL, dhPkey) == HITLS_NULL_INPUT);
    ASSERT_TRUE(HITLS_CFG_SetSecurityLevel(config, securityLevel) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_SetTmpDh(config, NULL) == HITLS_NULL_INPUT);
    if (SECURITY_GetSecbits(securityLevel) <= securityBits) {
        ASSERT_TRUE(HITLS_CFG_SetTmpDh(config, dhPkey) == HITLS_SUCCESS);
    } else {
        ASSERT_TRUE(HITLS_CFG_SetTmpDh(config, dhPkey) == HITLS_CRYPT_ERR_DH);
    }

EXIT:
    if (SECURITY_GetSecbits(securityLevel) > securityBits) {
        SAL_CRYPT_FreeDhKey(dhPkey);
    }
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

int32_t g_securityBits = 0;

static HITLS_CRYPT_Key *UT_TmpDhCb(HITLS_Ctx *ctx, int32_t isExport, uint32_t keyLen)
{
    (void)isExport;
    (void)keyLen;
    HITLS_CRYPT_Key *dhPkey = NULL;
    HITLS_Config *config = &ctx->config.tlsConfig;
    dhPkey = HITLS_CRYPT_GenerateDhKeyBySecbits(LIBCTX_FROM_CONFIG(config), ATTRIBUTE_FROM_CONFIG(config), config,
                                                g_securityBits);
    return dhPkey;
}

/* @
* @test  UT_TLS_CFG_SET_TMPDHCB_API_TC001
* @title  Set tmpdhcallback. The link setup status varies according to the security level.
* @precon  nan
* @brief
* 1. Set the RSA certificate and algorithm suite.
* 2. Set dh callback and generate dhkey through dhcb.
* 3. Set security level to 2, set tmpdh key to 80 bits, and set up a link.
* 4. Set security level to 2, set tmpdh key to 112 bits, and set up a link.
* 5. Set security level to 1, set tmpdh key to 128 bits, and set up a link.
* 6. Set security level to 2, set tmpdh key to 128 bits, and set up a link.
* @expect
* 1. The setting is successful.
* 2. The setting is successful.
* 3. The link fails to be set up.
* 4. The link is set up successfully.
* 5. The link is set up successfully.
* 6. The link is set up successfully.
@ */
/* BEGIN_CASE */
void UT_TLS_CFG_SET_TMPDHCB_API_TC001(int securityBits, int securityLevel)
{
    FRAME_Init();
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    uint16_t pfsCipherSuites[] = {HITLS_DHE_RSA_WITH_AES_128_GCM_SHA256};

    HITLS_Config *clientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL);
    ASSERT_TRUE(serverConfig != NULL);

    ASSERT_TRUE(HiTLS_X509_LoadCertAndKey(clientConfig, RSA_SHA_CA_PATH, RSA_SHA_CHAIN_PATH, RSA_SHA256_EE_PATH3, NULL,
                                          RSA_SHA256_PRIV_PATH3, NULL) == HITLS_SUCCESS);
    ASSERT_TRUE(HiTLS_X509_LoadCertAndKey(serverConfig, RSA_SHA_CA_PATH, RSA_SHA_CHAIN_PATH, RSA_SHA256_EE_PATH3, NULL,
                                          RSA_SHA256_PRIV_PATH3, NULL) == HITLS_SUCCESS);

    ASSERT_TRUE(HITLS_CFG_SetCipherSuites(clientConfig, pfsCipherSuites, sizeof(pfsCipherSuites) / sizeof(uint16_t)) ==
                HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_SetCipherSuites(serverConfig, pfsCipherSuites, sizeof(pfsCipherSuites) / sizeof(uint16_t)) ==
                HITLS_SUCCESS);

    HITLS_CFG_SetDhAutoSupport(serverConfig, false);
    g_securityBits = securityBits;
    ASSERT_TRUE(HITLS_CFG_SetTmpDhCb(serverConfig, UT_TmpDhCb) == HITLS_SUCCESS);
    FRAME_CertInfo certInfo = {0, 0, 0, 0, 0, 0};
    client = FRAME_CreateLinkWithCert(clientConfig, BSL_UIO_TCP, &certInfo);
    server = FRAME_CreateLinkWithCert(serverConfig, BSL_UIO_TCP, &certInfo);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    ASSERT_TRUE(HITLS_SetSecurityLevel(server->ssl, securityLevel) == HITLS_SUCCESS);

    if (SECURITY_GetSecbits(securityLevel) > securityBits) {
        // Error stack exists
        ASSERT_EQ(FRAME_CreateConnection(client, server, false, TRY_SEND_SERVER_KEY_EXCHANGE), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Accept(server->ssl), HITLS_MSG_HANDLE_ERR_GET_DH_KEY);
    } else {
        ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    }

EXIT:
    HITLS_CFG_FreeConfig(serverConfig);
    HITLS_CFG_FreeConfig(clientConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_SET_TMPDHCB_CLIENT_CHECK_API_TC001
* @title  Client verifies server DH key security during DHE handshake.
* @precon  nan
* @brief
*  1. Set the RSA certificate and DHE cipher suite.
*  2. On server: disable DH auto, generate DH key with specified secbits via HITLS_CFG_SetTmpDh.
*  3. On server: set security level to 0 (do not check its own key).
*  4. On client: set security level to specified level.
*  5. When client security level requires higher DH strength than server provides, connection fails.
*  6. When client security level is satisfied by server DH strength, connection succeeds.
* @expect
*  1. The setting is successful.
*  2. The setting is successful.
*  3. The setting is successful.
*  4. The setting is successful.
*  5. Connection fails.
*  6. Connection succeeds.
@ */
/* BEGIN_CASE */
void UT_TLS_CFG_SET_TMPDHCB_CLIENT_CHECK_API_TC001(int securityBits, int securityLevel)
{
    FRAME_Init();
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_CRYPT_Key *key = NULL;
    uint16_t pfsCipherSuites[] = {HITLS_DHE_RSA_WITH_AES_128_GCM_SHA256};

    HITLS_Config *clientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL);
    ASSERT_TRUE(serverConfig != NULL);

    ASSERT_TRUE(HiTLS_X509_LoadCertAndKey(clientConfig, RSA_SHA_CA_PATH, RSA_SHA_CHAIN_PATH, RSA_SHA256_EE_PATH3, NULL,
                                          RSA_SHA256_PRIV_PATH3, NULL) == HITLS_SUCCESS);
    ASSERT_TRUE(HiTLS_X509_LoadCertAndKey(serverConfig, RSA_SHA_CA_PATH, RSA_SHA_CHAIN_PATH, RSA_SHA256_EE_PATH3, NULL,
                                          RSA_SHA256_PRIV_PATH3, NULL) == HITLS_SUCCESS);

    ASSERT_TRUE(HITLS_CFG_SetCipherSuites(clientConfig, pfsCipherSuites, sizeof(pfsCipherSuites) / sizeof(uint16_t)) ==
                HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_SetCipherSuites(serverConfig, pfsCipherSuites, sizeof(pfsCipherSuites) / sizeof(uint16_t)) ==
                HITLS_SUCCESS);

    HITLS_CFG_SetDhAutoSupport(serverConfig, false);
    ASSERT_TRUE(HITLS_CFG_SetSecurityLevel(serverConfig, HITLS_SECURITY_LEVEL_ZERO) == HITLS_SUCCESS);
    key = HITLS_CRYPT_GenerateDhKeyBySecbits(LIBCTX_FROM_CONFIG(serverConfig), ATTRIBUTE_FROM_CONFIG(serverConfig),
        serverConfig, securityBits);
    ASSERT_TRUE(key != NULL);
    ASSERT_TRUE(HITLS_CFG_SetTmpDh(serverConfig, key) == HITLS_SUCCESS);
    key = NULL;

    FRAME_CertInfo certInfo = {0, 0, 0, 0, 0, 0};
    client = FRAME_CreateLinkWithCert(clientConfig, BSL_UIO_TCP, &certInfo);
    server = FRAME_CreateLinkWithCert(serverConfig, BSL_UIO_TCP, &certInfo);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);

    ASSERT_TRUE(HITLS_SetSecurityLevel(server->ssl, 0) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_SetSecurityLevel(client->ssl, securityLevel) == HITLS_SUCCESS);

    if (SECURITY_GetSecbits(securityLevel) > securityBits) {
        ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_MSG_HANDLE_UNSECURE_CIPHER_SUITE);
    } else {
        ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    }

EXIT:
    SAL_CRYPT_FreeDhKey(key);
    HITLS_CFG_FreeConfig(serverConfig);
    HITLS_CFG_FreeConfig(clientConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/**
 * @test UT_TLS_CFG_SET_CLIENTHELLOCB_API_TC001
 * @title Test the HITLS_CFG_SetClientHelloCb interface.
 * @precon nan
 * @brief HITLS_CFG_SetClientHelloCb
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer non-empty configuration information and leave callback empty. Expected result 1 is obtained.
* 3. Transfer non-empty configuration information and set callback to a non-empty value. Expected result 2 is obtained.
* @expect
* 1. Returns HITLS_NULL_INPUT
* 2. Returns HITLS_SUCCES
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_SET_CLIENTHELLOCB_API_TC001(int tlsVersion)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    int32_t cbRetVal = 0;
    ASSERT_TRUE(HITLS_CFG_SetClientHelloCb(config, UT_ClientHelloCb, &cbRetVal) == HITLS_NULL_INPUT);

    switch (tlsVersion) {
        case HITLS_VERSION_TLS12:
            config = HITLS_CFG_NewTLS12Config();
            break;
        case HITLS_VERSION_TLS13:
            config = HITLS_CFG_NewTLS13Config();
            break;
        default:
            config = NULL;
            break;
    }

    ASSERT_TRUE(HITLS_CFG_SetClientHelloCb(config, NULL, &cbRetVal) == HITLS_NULL_INPUT);

    ASSERT_TRUE(HITLS_CFG_SetClientHelloCb(config, UT_ClientHelloCb, &cbRetVal) == HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test UT_TLS_CFG_SET_COOKIEGENERATECB_API_TC001
* @title Test the HITLS_CFG_SetCookieGenCb interface.
* @precon nan
* @brief HITLS_CFG_SetCookieGenCb
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer non-empty configuration information and leave callback empty. Expected result 1 is obtained.
* 3. Transfer non-empty configuration information and set callback to a non-empty value. Expected result 2 is obtained.
* @expect
* 1. Returns HITLS_NULL_INPUT
* 2. Returns HITLS_SUCCES
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_SET_COOKIEGENERATECB_API_TC001(void)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    ASSERT_TRUE(HITLS_CFG_SetCookieGenCb(config, UT_CookieGenerateCb) == HITLS_NULL_INPUT);

    config = HITLS_CFG_NewDTLS12Config();

    ASSERT_TRUE(HITLS_CFG_SetCookieGenCb(config, NULL) == HITLS_SUCCESS);

    ASSERT_TRUE(HITLS_CFG_SetCookieGenCb(config, UT_CookieGenerateCb) == HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test UT_TLS_CFG_SET_COOKIEVERIFYCB_API_TC001
* @title Test the HITLS_CFG_SetCookieVerifyCb interface.
* @precon nan
* @brief HITLS_CFG_SetCookieVerifyCb
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer non-empty configuration information and leave callback empty. Expected result 1 is obtained.
* 3. Transfer non-empty configuration information and set callback to a non-empty value. Expected result 2 is obtained.
* @expect
* 1. Returns HITLS_NULL_INPUT
* 2. Returns HITLS_SUCCES
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_SET_COOKIEVERIFYCB_API_TC001(void)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    ASSERT_TRUE(HITLS_CFG_SetCookieVerifyCb(config, UT_CookieVerifyCb) == HITLS_NULL_INPUT);

    config = HITLS_CFG_NewDTLS12Config();

    ASSERT_TRUE(HITLS_CFG_SetCookieVerifyCb(config, NULL) == HITLS_SUCCESS);

    ASSERT_TRUE(HITLS_CFG_SetCookieVerifyCb(config, UT_CookieVerifyCb) == HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_SET_GET_VERSION_API_TC001
* @title  Test the HITLS_CFG_SetVersion, HITLS_CFG_GetMinVersion, and HITLS_CFG_GetMaxVersion interfaces.
* @precon  nan
* @brief HITLS_CFG_SetVersion
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer non-empty configuration information, set minVersion to 0, and set maxVersion to a value other than 0.
*    Expected result 2 is obtained.
* 3. Transfer non-empty configuration information, set minVersion to 0, and set maxVersion to 0. Expected result 3 is
*    obtained.
* 4. Transfer non-empty configuration information, set minVersion to 0, and set maxVersion to 0. Expected result 4 is
*    obtained.
* 5. Transfer non-empty configuration information, and set both minVersion and maxVersion to 0. Expected result 5 is
*    obtained.
* 5. Transfer non-empty configuration information, set minVersion to dtls, and set maxVersion to dtls. Expected result 5
*    is obtained.
* 6. Transfer non-empty configuration information, set minVersion to TLCP, and set maxVersion to TLCP. Expected result 5
*    is obtained.
* HITLS_CFG_GetMinVersion
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer an empty MinVersion pointer. Expected result 1 is obtained.
* 3. Transfer the non-null configuration information and the MinVersion pointer is not null. Expected result 5 is
*    obtained.
* HITLS_CFG_GetMaxVersion
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Pass an empty MaxVersion pointer. Expected result 1 is obtained.
* 3. Transfer non-null configuration information and ensure that the MaxVersion pointer is not null. Expected result 5
*    is obtained.
* @expect
* 1. Returns HITLS_NULL_INPUT
* 2. Returns HITLS_SUCCES and minVersion is HITLS_VERSION_SSL30.
* 3. Returns HITLS_SUCCES and maxVersion is HITLS_VERSION_TLS13.
* 4. The HITLS_SUCCES table is returned, and the version value is 0, which is cleared.
* 5. Returns HITLS_SUCCES with minVersion and maxVersion set to the configured values.
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_SET_GET_VERSION_API_TC001(void)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    HITLS_Config *dtlsConfig = NULL;
    HITLS_Config *tlcpConfig = NULL;
    uint16_t minVersion = 0;
    uint16_t maxVersion = 0;

    ASSERT_TRUE(HITLS_CFG_SetVersion(config, minVersion, maxVersion) == HITLS_NULL_INPUT);
    ASSERT_TRUE(HITLS_CFG_GetMinVersion(config, &minVersion) == HITLS_NULL_INPUT);
    ASSERT_TRUE(HITLS_CFG_GetMaxVersion(config, &maxVersion) == HITLS_NULL_INPUT);

    config = HITLS_CFG_NewTLSConfig();
    dtlsConfig = HITLS_CFG_NewDTLSConfig();
    tlcpConfig = HITLS_CFG_NewTLCPConfig();

    ASSERT_TRUE(HITLS_CFG_GetMinVersion(config, NULL) == HITLS_NULL_INPUT);
    ASSERT_TRUE(HITLS_CFG_GetMaxVersion(config, NULL) == HITLS_NULL_INPUT);

    ASSERT_TRUE(HITLS_CFG_SetVersion(config, 0, 0) == HITLS_SUCCESS);
    ASSERT_TRUE(config->version == TLS_VERSION_MASK);

    ASSERT_TRUE(HITLS_CFG_SetVersion(config, HITLS_VERSION_TLS12, HITLS_VERSION_TLS13) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetMinVersion(config, &minVersion) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetMaxVersion(config, &maxVersion) == HITLS_SUCCESS);
    ASSERT_TRUE(minVersion == HITLS_VERSION_TLS12 && maxVersion == HITLS_VERSION_TLS13);

    ASSERT_TRUE(HITLS_CFG_SetVersion(config, 0, HITLS_VERSION_TLS13) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetMinVersion(config, &minVersion) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetMaxVersion(config, &maxVersion) == HITLS_SUCCESS);
    ASSERT_TRUE(minVersion == HITLS_VERSION_TLS12 && maxVersion == HITLS_VERSION_TLS13);
    ASSERT_TRUE(HITLS_CFG_SetVersion(config, HITLS_VERSION_TLS12, 0) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetMinVersion(config, &minVersion) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetMaxVersion(config, &maxVersion) == HITLS_SUCCESS);
    ASSERT_TRUE(minVersion == HITLS_VERSION_TLS12 && maxVersion == HITLS_VERSION_TLS13);

    ASSERT_TRUE(HITLS_CFG_SetVersion(dtlsConfig, HITLS_VERSION_DTLS12, HITLS_VERSION_DTLS12) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetMinVersion(dtlsConfig, &minVersion) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetMaxVersion(dtlsConfig, &maxVersion) == HITLS_SUCCESS);
    ASSERT_TRUE(minVersion == HITLS_VERSION_DTLS12 && maxVersion == HITLS_VERSION_DTLS12);

    ASSERT_TRUE(HITLS_CFG_SetVersion(tlcpConfig, HITLS_VERSION_TLCP_DTLCP11, HITLS_VERSION_TLCP_DTLCP11) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetMinVersion(tlcpConfig, &minVersion) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_GetMaxVersion(tlcpConfig, &maxVersion) == HITLS_SUCCESS);
    ASSERT_TRUE(minVersion == HITLS_VERSION_TLCP_DTLCP11 && maxVersion == HITLS_VERSION_TLCP_DTLCP11);

EXIT:
    HITLS_CFG_FreeConfig(config);
    HITLS_CFG_FreeConfig(dtlsConfig);
    HITLS_CFG_FreeConfig(tlcpConfig);
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_GET_HASHID_API_TC001
* @title Test the HITLS_CFG_GetHashId interface.
* @precon nan
* @brief
*   1. Input an empty cipher suite. Expected result 1 is obtained.
*   2. Transfer an empty hashId. Expected result 1 is obtained.
*   3. Import the HITLS_RSA_WITH_AES_128_CBC_SHA cipher suite and set hashAlg to HITLS_HASH_BUTT. Expected result 2 is
*      obtained.
* @expect
*   1. Returns HITLS_NULL_INPUT
*   2. HITLS_SUCCESS is returned and HashId is HITLS_HASH_SHA1.
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_GET_HASHID_API_TC001(void)
{
    const HITLS_Cipher *cipher = NULL;
    HITLS_HashAlgo hashId = HITLS_HASH_BUTT;
    ASSERT_TRUE(HITLS_CFG_GetHashId(cipher, &hashId) == HITLS_NULL_INPUT);

    const uint16_t cipherID = HITLS_RSA_WITH_AES_128_CBC_SHA;
    cipher = HITLS_CFG_GetCipherByID(cipherID);
    ASSERT_TRUE(HITLS_CFG_GetHashId(cipher, NULL) == HITLS_NULL_INPUT);

    ASSERT_TRUE(HITLS_CFG_GetHashId(cipher, &hashId) == HITLS_SUCCESS);
    ASSERT_TRUE(hashId == HITLS_HASH_SHA1);
EXIT:
    return;
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_GET_MACID_API_TC001
* @title Test the HITLS_CFG_GetMacId interface.
* @precon nan
* @brief
*   1. Input an empty cipher suite. Expected result 1 is obtained.
*   2. Input an empty macAlg. Expected result 1
*   3. Input the HITLS_RSA_WITH_AES_128_CBC_SHA cipher suite and set macAlg to HITLS_MAC_BUTT. Expected result 2 is
*      obtained.
* @expect
*   1. Returns HITLS_NULL_INPUT
*   2. Returns HITLS_SUCCESS and macAlg is HITLS_MAC_1.
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_GET_MACID_API_TC001(void)
{
    const HITLS_Cipher *cipher = NULL;
    HITLS_MacAlgo macAlg = HITLS_MAC_BUTT;
    ASSERT_TRUE(HITLS_CFG_GetMacId(cipher, &macAlg) == HITLS_NULL_INPUT);

    const uint16_t cipherID = HITLS_RSA_WITH_AES_128_CBC_SHA;
    cipher = HITLS_CFG_GetCipherByID(cipherID);
    ASSERT_TRUE(HITLS_CFG_GetMacId(cipher, NULL) == HITLS_NULL_INPUT);

    ASSERT_TRUE(HITLS_CFG_GetMacId(cipher, &macAlg) == HITLS_SUCCESS);
    ASSERT_TRUE(macAlg == HITLS_MAC_1);
EXIT:
    return;
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_GET_KEYEXCHID_API_TC001
* @title Test the HITLS_CFG_GetKeyExchId interface.
* @precon nan
* @brief
* 1. Input an empty cipher suite. Expected result 1 is obtained.
* 2. Input null kxAlg. Expected result 1
* 3. Input the HITLS_RSA_WITH_AES_128_CBC_SHA cipher suite and set kxAlg to HITLS_KEY_EXCH_BUTT. Expected result 2 is
*    obtained.
* @expect
* 1. Returns HITLS_NULL_INPUT
* 2. Returns HITLS_SUCCESS and kxAlg is HITLS_KEY_EXCH_RSA.
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_GET_KEYEXCHID_API_TC001(void)
{
    const HITLS_Cipher *cipher = NULL;
    HITLS_KeyExchAlgo kxAlg = HITLS_KEY_EXCH_BUTT;
    ASSERT_TRUE(HITLS_CFG_GetKeyExchId(cipher, &kxAlg) == HITLS_NULL_INPUT);

    const uint16_t cipherID = HITLS_RSA_WITH_AES_128_CBC_SHA;
    cipher = HITLS_CFG_GetCipherByID(cipherID);
    ASSERT_TRUE(HITLS_CFG_GetKeyExchId(cipher, NULL) == HITLS_NULL_INPUT);

    ASSERT_TRUE(HITLS_CFG_GetKeyExchId(cipher, &kxAlg) == HITLS_SUCCESS);
    ASSERT_TRUE(kxAlg == HITLS_KEY_EXCH_RSA);
EXIT:
    return;
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_GET_CIPHERSUITESTDNAME_API_TC001
* @title Test the HITLS_CFG_GetCipherSuiteStdName interface.
* @precon nan
* @brief
*   1. Input an empty cipher suite. Expected result 1 is obtained.
*   2.Import the HITLS_RSA_WITH_AES_128_CBC_SHA cipher suite. Expected result 2 is obtained.
* @expect
*   1. Return "(NONE)"
*   2. Return "TLS_RSA_WITH_AES_128_CBC_SHA256"
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_GET_CIPHERSUITESTDNAME_API_TC001(void)
{
    const HITLS_Cipher *cipher = NULL;
    ASSERT_TRUE(strcmp((char *)HITLS_CFG_GetCipherSuiteStdName(cipher),"(NONE)") == 0);

    const uint16_t cipherID = HITLS_RSA_WITH_AES_128_CBC_SHA;
    cipher = HITLS_CFG_GetCipherByID(cipherID);
    ASSERT_TRUE(strcmp((char *)HITLS_CFG_GetCipherSuiteStdName(cipher),"TLS_RSA_WITH_AES_128_CBC_SHA") == 0);
EXIT:
    return;
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_CIPHER_ISAEAD_API_TC001
* @title Test the HITLS_CIPHER_IsAead interface.
* @precon nan
* @brief
*   1. Input an empty cipher suite. Expected result 1 is obtained.
*   2. Import the HITLS_RSA_WITH_AES_128_GCM_SHA256 cipher suite. Expected result 2 is obtained.
* @expect
*   1. Returns HITLS_NULL_INPUT
*   2. Returns HITLS_SUCCESS and isAead is true.
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_CIPHER_ISAEAD_API_TC001(void)
{
    const HITLS_Cipher *cipher = NULL;
    bool isAead = false;
    ASSERT_TRUE(HITLS_CIPHER_IsAead(cipher, &isAead) == HITLS_NULL_INPUT);

    const uint16_t cipherID = HITLS_RSA_WITH_AES_128_GCM_SHA256;
    cipher = HITLS_CFG_GetCipherByID(cipherID);
    ASSERT_TRUE(HITLS_CIPHER_IsAead(cipher, NULL) == HITLS_NULL_INPUT);

    ASSERT_TRUE(HITLS_CIPHER_IsAead(cipher, &isAead) == HITLS_SUCCESS);
    ASSERT_TRUE(isAead == true);
EXIT:
    return;
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_SET_GET_VERSIONSUPPORT_API_TC001
* @spec  -
* @title Test the HITLS_CFG_SetVersionSupport and HITLS_CFG_GetVersionSupport interfaces.
* @precon nan
* @brief HITLS_CFG_SetVersionSupport
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer non-empty configuration information and set version to an invalid value. Expected result 2 is obtained.
* 3. Transfer non-empty configuration information and set version to a valid value. Expected result 3 is obtained.
* HITLS_CFG_GetVersionSupport
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Pass the null version pointer. Expected result 1 is obtained.
* 3. Transfer non-null configuration information and ensure that the version pointer is not null. Expected result 4 is
*    obtained.
* @expect
* 1. Returns HITLS_NULL_INPUT
* 2. HITLS_SUCCES is returned, and invalid values in config are filtered out.
* 3. HITLS_SUCCES is returned and config is the expected value.
* 4. The HITLS_SUCCES parameter is returned, and the version parameter is set to the value recorded in the config file.
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_SET_GET_VERSIONSUPPORT_API_TC001()
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    uint32_t version = 0;

    ASSERT_TRUE(HITLS_CFG_SetVersionSupport(config, version) == HITLS_NULL_INPUT);
    ASSERT_TRUE(HITLS_CFG_GetVersionSupport(config, &version) == HITLS_NULL_INPUT);

    config = HITLS_CFG_NewTLSConfig();

    ASSERT_TRUE(HITLS_CFG_GetVersionSupport(config, NULL) == HITLS_NULL_INPUT);

    version = (TLS13_VERSION_BIT << 1) | TLS13_VERSION_BIT | TLS12_VERSION_BIT;
    ASSERT_TRUE(HITLS_CFG_SetVersionSupport(config, version) == HITLS_SUCCESS);
    ASSERT_TRUE(config->minVersion == HITLS_VERSION_TLS12 && config->maxVersion == HITLS_VERSION_TLS13);
    version = TLS13_VERSION_BIT | TLS12_VERSION_BIT;
    ASSERT_TRUE(HITLS_CFG_SetVersionSupport(config, version) == HITLS_SUCCESS);
    ASSERT_TRUE(config->minVersion == HITLS_VERSION_TLS12 && config->maxVersion == HITLS_VERSION_TLS13);
    uint32_t getversion = 0;
    ASSERT_TRUE(HITLS_CFG_GetVersionSupport(config, &getversion) == HITLS_SUCCESS);
    ASSERT_TRUE(getversion == config->version);
EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_SET_GET_QUIETSHUTDOWN_API_TC001
* @title Test the HITLS_CFG_SetQuietShutdown and HITLS_CFG_GetQuietShutdown interfaces.
* @precon nan
* @brief HITLS_CFG_SetQuietShutdown
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer non-empty configuration information and set mode to an invalid value. Expected result 2 is obtained.
* 3. Transfer non-empty configuration information and set mode to a valid value. Expected result 3 is obtained.
* HITLS_CFG_GetQuietShutdown
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer a null mode pointer. Expected result 1 is obtained.
* 3. Transfer non-null configuration information and ensure that the mode pointer is not null. Expected result 3 is
*    obtained.
* @expect
* 1. Returns HITLS_NULL_INPUT
* 2. Returns HITLS_CONFIG_INVALID_SET
* 3. Returns HITLS_SUCCES
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_SET_GET_QUIETSHUTDOWN_API_TC001(int tlsVersion)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    int32_t mode = 0;

    ASSERT_TRUE(HITLS_CFG_SetQuietShutdown(config, mode) == HITLS_NULL_INPUT);
    ASSERT_TRUE(HITLS_CFG_GetQuietShutdown(config, &mode) == HITLS_NULL_INPUT);
    switch (tlsVersion) {
        case HITLS_VERSION_TLS12:
            config = HITLS_CFG_NewTLS12Config();
            break;
        case HITLS_VERSION_TLS13:
            config = HITLS_CFG_NewTLS13Config();
            break;
        default:
            config = NULL;
            break;
    }

    ASSERT_TRUE(HITLS_CFG_GetQuietShutdown(config, NULL) == HITLS_NULL_INPUT);
    mode = 1;
    ASSERT_TRUE(HITLS_CFG_SetQuietShutdown(config, mode) == HITLS_SUCCESS);
    mode = 2;
    ASSERT_TRUE(HITLS_CFG_SetQuietShutdown(config, mode) == HITLS_CONFIG_INVALID_SET);

    int32_t getMode = -1;
    ASSERT_TRUE(HITLS_CFG_GetQuietShutdown(config, &getMode) == HITLS_SUCCESS);
    ASSERT_TRUE(getMode == config->isQuietShutdown);
EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_SET_GET_CIPHERSERVERPREFERENCE_API_TC001
* @title Test the HITLS_CFG_SetCipherServerPreference and HITLS_CFG_GetCipherServerPreference interfaces.
* @precon nan
* @brief HITLS_CFG_SetCipherServerPreference
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer non-empty configuration information and set isSupport to an invalid value. Expected result 2 is obtained.
* 3. Transfer a non-empty configuration information and set isSupport to a valid value. Expected result 3 is obtained.
* HITLS_CFG_GetCipherServerPreference
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer an empty isSupport pointer. Expected result 1 is obtained.
* 3. Transfer the non-null configuration information and the isSupport pointer is not null. Expected result 3 is
*    obtained.
* @expect
* 1. Returns HITLS_NULL_INPUT
* 2. HITLS_SUCCES is returned and config->isSupportServerPreference is set to true.
* 3. Returns HITLS_SUCCES, and config->isSupportServerPreference is true or false.
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_SET_GET_CIPHERSERVERPREFERENCE_API_TC001(int tlsVersion)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    bool isSupport = false;
    bool getIsSupport = false;
    ASSERT_TRUE(HITLS_CFG_SetCipherServerPreference(config, isSupport) == HITLS_NULL_INPUT);
    ASSERT_TRUE(HITLS_CFG_GetCipherServerPreference(config, &getIsSupport) == HITLS_NULL_INPUT);

    switch (tlsVersion) {
        case HITLS_VERSION_TLS12:
            config = HITLS_CFG_NewTLS12Config();
            break;
        case HITLS_VERSION_TLS13:
            config = HITLS_CFG_NewTLS13Config();
            break;
        default:
            config = NULL;
            break;
    }

    ASSERT_TRUE(HITLS_CFG_GetCipherServerPreference(config, NULL) == HITLS_NULL_INPUT);
    isSupport = true;
    ASSERT_TRUE(HITLS_CFG_SetCipherServerPreference(config, isSupport) == HITLS_SUCCESS);
    isSupport = 2;
    ASSERT_TRUE(HITLS_CFG_SetCipherServerPreference(config, isSupport) == HITLS_SUCCESS);
    ASSERT_TRUE(config->isSupportServerPreference = true);
    isSupport = false;
    ASSERT_TRUE(HITLS_CFG_SetCipherServerPreference(config, isSupport) == HITLS_SUCCESS);

    ASSERT_TRUE(HITLS_CFG_GetCipherServerPreference(config, &getIsSupport) == HITLS_SUCCESS);
    ASSERT_TRUE(getIsSupport == false);
EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_SET_GET_HELLO_VERIFY_REQ_API_TC001
* @title Test the HITLS_CFG_SetDtlsCookieExchangeSupport and HITLS_CFG_GetDtlsCookieExchangeSupport interfaces.
* @precon nan
* @brief HITLS_CFG_SetDtlsCookieExchangeSupport
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer non-empty configuration information and set isSupport to an invalid value. Expected result 2 is obtained.
* 3. Transfer a non-empty configuration information and set isSupport to a valid value. Expected result 3 is obtained.
* HITLS_CFG_GetDtlsCookieExchangeSupport
* 1. Import empty configuration information. Expected result 1 is obtained.
* 2. Transfer an empty isSupport pointer. Expected result 1 is obtained.
* 3. Transfer the non-null configuration information and the isSupport pointer is not null. Expected result 3 is
*    obtained.
* @expect
* 1. Returns HITLS_NULL_INPUT
* 2. HITLS_SUCCES is returned and config->isSupportDtlsCookieExchange is set to true.
* 3. Returns HITLS_SUCCES, and config->isSupportDtlsCookieExchange is true or false.
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_SET_GET_HELLO_VERIFY_REQ_API_TC001(void)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    bool isSupport = false;
    bool getIsSupport = false;
    ASSERT_TRUE(HITLS_CFG_SetDtlsCookieExchangeSupport(config, isSupport) == HITLS_NULL_INPUT);
    ASSERT_TRUE(HITLS_CFG_GetDtlsCookieExchangeSupport(config, &getIsSupport) == HITLS_NULL_INPUT);

    config = HITLS_CFG_NewDTLS12Config();

    ASSERT_TRUE(HITLS_CFG_GetDtlsCookieExchangeSupport(config, NULL) == HITLS_NULL_INPUT);
    isSupport = true;
    ASSERT_TRUE(HITLS_CFG_SetDtlsCookieExchangeSupport(config, isSupport) == HITLS_SUCCESS);

    ASSERT_TRUE(config->isSupportDtlsCookieExchange = true);
    isSupport = false;
    ASSERT_TRUE(HITLS_CFG_SetDtlsCookieExchangeSupport(config, isSupport) == HITLS_SUCCESS);

    ASSERT_TRUE(HITLS_CFG_GetDtlsCookieExchangeSupport(config, &getIsSupport) == HITLS_SUCCESS);
    ASSERT_TRUE(getIsSupport == false);
EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test UT_TLS_CFG_SET_RENEGOTIATIONSUPPORT_FUNC_TC001
* @title Test the function of supporting the renegotiation function by setting the HITLS_CFG_SetRenegotiationSupport and
*        obtaining the function of supporting the renegotiation function by the HITLS_CFG_GetRenegotiationSupport.
* @precon nan
* @brief    1. Call HITLS_CFG_SetRenegotiationSupport to disable renegotiation. Expected result 1 is obtained.
*            2. Invoke the HITLS_CFG_GetRenegotiationSupport interface to obtain the configured value. (Expected result
*                2)
*            3. Invoke the HITLS_SetRenegotiationSupport interface to support renegotiation. Expected result 3 is
*                obtained.
*            4. Invoke the HITLS_GetRenegotiationSupport interface to obtain the configured value. Expected result 4 is
*                obtained.
*            5. Establish a connection. and check whether the value of isSecureRenegotiation in the
*               negotiation information is true. Expected result 5 is obtained.
*            6. Perform renegotiation. Expected result 6 is obtained.
* @expect   1. Setting succeeded.
*            2. The interface returns false.
*            3. The setting is successful.
*            4. The interface returns true.
*            5. The value of isSecureRenegotiation is true.
*            6. The renegotiation succeeds.
@ */
/* BEGIN_CASE */
void UT_TLS_CFG_SET_GET_RENEGOTIATIONSUPPORT_FUNC_TC001()
{
    FRAME_Init();
    FRAME_LinkObj *clientRes;
    FRAME_LinkObj *serverRes;
    HITLS_Config *config = NULL;
    bool supportrenegotiation = false;
    config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    HITLS_CFG_SetRenegotiationSupport(config, false);
    HITLS_CFG_GetRenegotiationSupport(config, &supportrenegotiation);
    ASSERT_TRUE(supportrenegotiation == false);

    clientRes = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(clientRes != NULL);
    serverRes = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(serverRes != NULL);

    HITLS_SetRenegotiationSupport(clientRes->ssl, true);
    HITLS_SetRenegotiationSupport(serverRes->ssl, true);
    HITLS_GetRenegotiationSupport(clientRes->ssl, &supportrenegotiation);
    ASSERT_TRUE(supportrenegotiation == true);

    FRAME_CreateConnection(clientRes, serverRes, true, HS_STATE_BUTT);
    ASSERT_TRUE(clientRes->ssl->state == CM_STATE_TRANSPORTING);
    ASSERT_TRUE(serverRes->ssl->state == CM_STATE_TRANSPORTING);
    ASSERT_TRUE(HITLS_Renegotiate(serverRes->ssl) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_Renegotiate(clientRes->ssl) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_CreateRenegotiationState(clientRes, serverRes, true, HS_STATE_BUTT) == HITLS_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(clientRes);
    FRAME_FreeLink(serverRes);
}
/* END_CASE */

/** @
* @test UT_TLS_CFG_SET_ECPOINTFORMATS_FUNC_TC001
* @title Set the normal dot format value.
* @precon nan
* @brief    1. Set pointFormats to HITLS_POINT_FORMAT_UNCOMPRESSED and invoke the HITLS_CFG_SetEcPointFormats interface.
*            Expected result 1 is obtained.
*           2. Set pointFormats to HITLS_POINT_FORMAT_BUTT and invoke the HITLS_CFG_SetEcPointFormats interface.
*           (Expected result 2)
*           3. Use config to generate ctx, due to the result 3
*           4. Set pointFormats to HITLS_POINT_FORMAT_UNCOMPRESSED again and generate ctx again. Expected result 4 is
*            obtained. Set pointFormats to HITLS_POINT_FORMAT_UNCOMPRESSED and invoke the HITLS_SetEcPointFormats
*            interface. (Expected result 2)
*           5. Set pointFormats to HITLS_POINT_FORMAT_UNCOMPRESSED and invoke the HITLS_SetEcPointFormats interface.
*              Expected result 2 is obtained.
* @expect   1. Interface return value, HITLS_SUCCESS
*           2. Interface return value: HITLS_SUCCESS
*           3. Failed to generate the file.
*           4. The file is generated successfully.
*           5. The setting is successful.
@ */
/* BEGIN_CASE */
void UT_TLS_CFG_SET_ECPOINTFORMATS_FUNC_TC001(int version)
{
    FRAME_Init();
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Config *Config = NULL;
    HITLS_Ctx *ctx = NULL;
    Config = GetHitlsConfigViaVersion(version);
    ASSERT_TRUE(Config != NULL);
    const uint8_t pointFormats[] = {HITLS_POINT_FORMAT_UNCOMPRESSED};
    uint32_t pointFormatsSize = sizeof(pointFormats) / sizeof(uint8_t);
    ASSERT_TRUE(HITLS_CFG_SetEcPointFormats(Config, pointFormats, pointFormatsSize) == HITLS_SUCCESS);
    const uint8_t pointFormats2[] = {HITLS_POINT_FORMAT_BUTT};
    uint32_t pointFormatsSize2 = sizeof(pointFormats2) / sizeof(uint8_t);
    ASSERT_TRUE(HITLS_CFG_SetEcPointFormats(Config, pointFormats2, pointFormatsSize2) == HITLS_SUCCESS);
    // Error stack exists
    ctx = HITLS_New(Config);
    if(version == TLS1_2){
        ASSERT_TRUE(ctx == NULL);
    }

    HITLS_Free(ctx);

    ASSERT_TRUE(HITLS_CFG_SetEcPointFormats(Config, pointFormats, pointFormatsSize) == HITLS_SUCCESS);
    ctx = HITLS_New(Config);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_TRUE(HITLS_SetEcPointFormats(ctx, pointFormats, pointFormatsSize) == HITLS_SUCCESS);
    client = FRAME_CreateLink(Config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(Config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(Config);
    HITLS_Free(ctx);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

typedef struct {
    HITLS_Config *config;
    FRAME_LinkObj *client;
    FRAME_LinkObj *server;
    HITLS_HandshakeState state;
    bool isClient;
    int32_t emsMode;
    bool isSupportClientVerify;
    bool isSupportNoClientCert;
    bool isSupportRenegotiation;
    bool isSupportSessionTicket;
    bool needStopBeforeRecvCCS;
} HandshakeTestInfo;

/** @
* @test  UT_TLS_CFG_SET_GROUPS_FUNC_TC001
* @title Sets the elliptic curve that does not exist.
* @precon nan
* @brief    1. Set group to 0x0001 and invoke the HITLS_CFG_SetGroups interface. Expected result 1 is obtained.
*           2. Establish a connection. Check whether the group value in the client hello message sent by the client is
*              0x0001.Expected result 2 is obtained.
*           3. Establish a connection and check whether the connection is successfully established. (Expected result 3)
* @expect   1. Interface HITLS_SUCCESS
*           2. The value of group in the client hello message is 0x0001.
*           3. connection establishment fails.
@ */
/* BEGIN_CASE */
void UT_TLS_CFG_SET_GROUPS_FUNC_TC001(int version)
{
    FRAME_Init();
    HandshakeTestInfo testInfo = {0};
    uint16_t group[] = {ERROR_HITLS_GROUP};
    uint32_t grouplength = sizeof(group) / sizeof(uint16_t);
    testInfo.isClient = false;
    testInfo.config = GetHitlsConfigViaVersion(version);
    ASSERT_TRUE(testInfo.config != NULL);
    ASSERT_TRUE(HITLS_CFG_SetGroups(testInfo.config, group, grouplength) == HITLS_SUCCESS);
    if (version == TLS1_2) {
        uint16_t cipherSuite[] = {HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256};
        HITLS_CFG_SetCipherSuites(testInfo.config, cipherSuite, sizeof(cipherSuite) / sizeof(uint16_t));
    }
    FRAME_CertInfo certInfo = {
        "rsa_sha/ca-3072.der:rsa_sha/inter-3072.der",
        "rsa_sha/inter-3072.der",
        "rsa_sha/end-sha256.der",
        NULL,
        "rsa_sha/end-sha256.key.der",
        NULL,
    };
    testInfo.client = FRAME_CreateLinkWithCert(testInfo.config, BSL_UIO_TCP, &certInfo);
    ASSERT_TRUE(testInfo.client != NULL);
    testInfo.server = FRAME_CreateLinkWithCert(testInfo.config, BSL_UIO_TCP, &certInfo);
    ASSERT_TRUE(testInfo.server != NULL);
    ASSERT_EQ(FRAME_CreateConnection(testInfo.client, testInfo.server, testInfo.isClient, HS_STATE_BUTT),
        HITLS_MSG_HANDLE_ILLEGAL_SELECTED_GROUP);

EXIT:
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
}
/* END_CASE */

/** @
* @test UT_TLS_CFG_SET_SIGNATURE_FUNC_TC001
* @title Set a nonexistent signature algorithm.
* @precon nan
* @brief
*    1. Set Signature to 0xffff and call the HITLS_CFG_SetSignature interface. (Expected result 1)
* @expect
*    1. Interface return value: HITLS_CONFIG_INVALID_LENGTH
@ */
/* BEGIN_CASE */
void UT_TLS_CFG_SET_SIGNATURE_FUNC_TC001(int version)
{
    FRAME_Init();
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Config *config = NULL;
    config = GetHitlsConfigViaVersion(version);
    ASSERT_TRUE(config != NULL);
    uint16_t signAlgs[] = {ERROR_HITLS_SIGNATURE};

    ASSERT_TRUE(HITLS_CFG_SetSignature(config, signAlgs, sizeof(signAlgs) / sizeof(uint16_t)) == HITLS_SUCCESS);
    client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client == NULL);
    server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server == NULL);

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

void ExampleInfoCallback(const HITLS_Ctx *ctx, int32_t eventType, int32_t value)
{
    (void)ctx;
    (void)eventType;
    (void)value;
}

#define MSG_CB_PRINT_LEN 500

void msg_callback(int32_t writePoint, int32_t tlsVersion, int32_t contentType, const void *msg,
                    uint32_t msgLen, HITLS_Ctx *ctx, void *arg)
{
   (void)writePoint;
   (void)tlsVersion;
   (void)contentType;
   (void)msg;
   (void)msgLen;
   (void)ctx;
   (void)arg;
}

/* @
* @test  UT_TLS_CFG_InfoCb_API_TC001
* @title  InfoCb Interface Parameter Test
* @precon  nan
* @brief
1. Use the HITLS_CFG_GetInfoCb without HITLS_CFG_SetInfoCb. Expected result 1 is obtained.
2. Use the HITLS_CFG_SetInfoCb interface to set callback. Expected result 2
3. Use the HITLS_CFG_GetInfoCb . Expected result 3
4. Use the HITLS_CFG_GetInfoCb with the parameter is NULL . Expected result 4
* @expect
1. Return the NULL.
2. Return the HITLS_SUCCESS
3. Return value is not NULL.
4. Return the NULL.
@ */
/* BEGIN_CASE */
void UT_TLS_CFG_InfoCb_API_TC001(void)
{
    FRAME_Init();

    HITLS_Config *config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    HITLS_InfoCb infoCallBack = HITLS_CFG_GetInfoCb(config);
    ASSERT_TRUE(infoCallBack == NULL);
    int32_t ret = HITLS_CFG_SetInfoCb(config, ExampleInfoCallback);
    ASSERT_TRUE(ret == HITLS_SUCCESS);
    infoCallBack = HITLS_CFG_GetInfoCb(config);
    ASSERT_TRUE(infoCallBack != NULL);
    infoCallBack = HITLS_CFG_GetInfoCb(NULL);
    ASSERT_TRUE(infoCallBack == NULL);
EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/* @
* @test  UT_TLS_CFG_SetMsgCb_API_TC001
* @title  HITLS_CFG_SetMsgCb Interface Parameter Test
* @precon  nan
* @brief
1. Set config to NULL. Expected result 1 is obtained.
2. Invoke the HITLS_CFG_SetMsgCb interface to set callback. (Expected result 2)
* @expect
1. Return the HITLS_NULL_INPUT message.
2. Return the HITLS_SUCCESS
@ */
/* BEGIN_CASE */
void UT_TLS_CFG_SetMsgCb_API_TC001()
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(tlsConfig != NULL);
    ASSERT_EQ(HITLS_CFG_SetMsgCb(NULL, msg_callback), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_CFG_SetMsgCb(tlsConfig, msg_callback), HITLS_SUCCESS);
EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
}
/* END_CASE */

/* @
* @test  UT_TLS_SetMsgCbArg_API_TC001
* @title  HITLS_SetMsgCbArg Interface Parameter Test
* @precon  nan
* @brief  1. Set config to NULL. Expected result 1 is obtained.
2. Use the HITLS_SetMsgCbArg interface to set Arg. Expected result 2 is obtained.
* @expect 1. The HITLS_NULL_INPUT message is returned.
2. Return the HITLS_SUCCESS
@ */
/* BEGIN_CASE */
void UT_TLS_SetMsgCbArg_API_TC001()
{
    FRAME_Init();
    HITLS_Config *tlsConfig;
    tlsConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(tlsConfig != NULL);
    HITLS_Ctx *ctx = HITLS_New(tlsConfig);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_SetMsgCbArg(NULL, msg_callback), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_SetMsgCbArg(ctx, msg_callback), HITLS_SUCCESS);
EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    HITLS_Free(ctx);
}
/* END_CASE */

/* @
* @test  UT_TLS_CFG_SetMsgCbArg_API_TC001
* @title  HITLS_CFG_SetMsgCbArg Interface Parameter Test
* @precon  nan
* @brief  1. Set config to NULL. Expected result 1 is obtained.
2. Use the HITLS_CFG_SetMsgCbArg interface to set Arg. Expected result 2 is obtained.
* @expect 1. The HITLS_NULL_INPUT message is returned.
2. Return the HITLS_SUCCESS
@ */
/* BEGIN_CASE */
void UT_TLS_CFG_SetMsgCbArg_API_TC001()
{
    FRAME_Init();
    HITLS_Config *tlsConfig;
    tlsConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(tlsConfig != NULL);
    ASSERT_EQ(HITLS_CFG_SetMsgCbArg(NULL, msg_callback), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_CFG_SetMsgCbArg(tlsConfig, msg_callback), HITLS_SUCCESS);
EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
}
/* END_CASE */

/* Max number of msg callback invocations recorded in one test case */
#define MSG_CB_SEQ_MAX_NUM 128
/* CCS message body is fixed to 0x01 in TLS1.3 middlebox compatibility mode (RFC 8446 5.) */
#define MSG_CB_CCS_BODY 0x01

typedef struct {
    int32_t writePoint;
    int32_t version;
    int32_t contentType;
    uint8_t msgType; /* first byte of msg when msg is not empty */
} MsgCbSeqItem;

typedef struct {
    uint32_t num;
    MsgCbSeqItem items[MSG_CB_SEQ_MAX_NUM];
} MsgCbSeqRecorder;

static void UT_MsgCbSeqCb(int32_t writePoint, int32_t tlsVersion, int32_t contentType,
    const void *msg, uint32_t msgLen, HITLS_Ctx *ctx, void *arg)
{
    (void)ctx;
    MsgCbSeqRecorder *recorder = (MsgCbSeqRecorder *)arg;
    if (recorder == NULL || recorder->num >= MSG_CB_SEQ_MAX_NUM) {
        return;
    }
    MsgCbSeqItem *item = &recorder->items[recorder->num];
    item->writePoint = writePoint;
    item->version = tlsVersion;
    item->contentType = contentType;
    item->msgType = (msg != NULL && msgLen > 0) ? ((const uint8_t *)msg)[0] : 0;
    recorder->num++;
}

/* Expected callback row. msgType is the expected first byte of msg and is ignored when it is 0 */
typedef struct {
    int32_t writePoint;
    int32_t version;
    int32_t contentType;
    uint8_t msgType;
} MsgCbExpectItem;

/* Check recorder->items[idx] against one expected row */
static bool UT_MsgCbMatchRow(const MsgCbSeqRecorder *recorder, uint32_t idx, const MsgCbExpectItem *expect)
{
    if (recorder == NULL || expect == NULL || idx >= recorder->num) {
        return false;
    }
    const MsgCbSeqItem *item = &recorder->items[idx];
    return item->writePoint == expect->writePoint && item->version == expect->version &&
        item->contentType == expect->contentType &&
        (expect->msgType == 0 || item->msgType == expect->msgType);
}

static void UT_MsgCbPrintRow(const char *tag, uint32_t idx, int32_t writePoint, int32_t version,
    int32_t contentType, uint8_t msgType)
{
    printf("%s row %u: (w=%d, v=0x%04x, ct=%d, type=0x%02x)\n", tag, idx, writePoint, version,
        contentType, msgType);
}

/* Check the recorded callback sequence against the expected table, print both rows on mismatch */
static bool UT_MsgCbCheckTable(const MsgCbSeqRecorder *recorder, const MsgCbExpectItem *table, uint32_t tableLen)
{
    for (uint32_t i = 0; i < tableLen; i++) {
        if (!UT_MsgCbMatchRow(recorder, i, &table[i])) {
            UT_MsgCbPrintRow("expect", i, table[i].writePoint, table[i].version,
                table[i].contentType, table[i].msgType);
            if (i < recorder->num) {
                UT_MsgCbPrintRow("actual", i, recorder->items[i].writePoint, recorder->items[i].version,
                    recorder->items[i].contentType, recorder->items[i].msgType);
            } else {
                printf("actual row %u: none\n", i);
            }
            return false;
        }
    }
    return true;
}

/* writePoint of the separator row that ends the client section of g_msgCbExpectTable */
#define MSG_CB_TABLE_SPLIT (-1)

#define MSG_CB_DTLS13_UNI_HEADER_E2 0x2e
#define MSG_CB_DTLS13_UNI_HEADER_E3 0x2f

/*
 * The one and only expected table of UT_TLS_CFG_SetMsgCb_FUNC_TC001. It lists every msg callback
 * of a TLS1.3 connection on both ends, so the handshake read/write messages and the application
 * data phase are fully covered by one table. Each record reports RECORD_HEADER first, encrypted
 * records report RECORD_INNER_CONTENT_TYPE next, and the message payload is reported last.
 * The rows before the separator row are the callbacks of the client, and the rows after it are
 * the callbacks of the server. The two sections are independent, so the driving order of the
 * two ends does not matter. Per RFC 8446 5.1, the outer record type of every encrypted record
 * is REC_TYPE_APP (0x17), while the inner content type callback reports the real record type.
 */
static const MsgCbExpectItem g_msgCbExpectTable[] = {
    /* ==== client section: every record the client writes and reads ==== */
    /* Client writes ClientHello: record header (legacy version TLS1.0), then the handshake message */
    {1, HITLS_VERSION_TLS10, RECORD_HEADER, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, CLIENT_HELLO},
    /* Client reads ServerHello */
    {0, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, SERVER_HELLO},
    /* Client reads the CCS record of the server for middlebox compatibility */
    {0, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_CHANGE_CIPHER_SPEC},
    {0, HITLS_VERSION_TLS13, REC_TYPE_CHANGE_CIPHER_SPEC, MSG_CB_CCS_BODY},
    /* Client reads the encrypted server flight: EncryptedExtensions | Certificate | CertificateVerify | Finished */
    {0, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_APP},
    {0, HITLS_VERSION_TLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, ENCRYPTED_EXTENSIONS},
    {0, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_APP},
    {0, HITLS_VERSION_TLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, CERTIFICATE},
    {0, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_APP},
    {0, HITLS_VERSION_TLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, CERTIFICATE_VERIFY},
    {0, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_APP},
    {0, HITLS_VERSION_TLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, FINISHED},
    /* Client writes the CCS record for middlebox compatibility */
    {1, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_CHANGE_CIPHER_SPEC},
    {1, HITLS_VERSION_TLS13, REC_TYPE_CHANGE_CIPHER_SPEC, MSG_CB_CCS_BODY},
    /* Client writes Finished: record header, inner content type, then the handshake message */
    {1, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_APP},
    {1, HITLS_VERSION_TLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, FINISHED},
    /* Client writes application data: record header, then inner content type */
    {1, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_APP},
    {1, HITLS_VERSION_TLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_APP},
    /* Separator row between the client rows and the server rows, never matched */
    {MSG_CB_TABLE_SPLIT, 0, 0, 0},
    /* ==== server section: every record the server writes and reads ==== */
    /* Server reads ClientHello: record header (legacy version TLS1.0), then the handshake message */
    {0, HITLS_VERSION_TLS10, RECORD_HEADER, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, CLIENT_HELLO},
    /* Server writes ServerHello */
    {1, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, SERVER_HELLO},
    /* Server writes the CCS record for middlebox compatibility */
    {1, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_CHANGE_CIPHER_SPEC},
    {1, HITLS_VERSION_TLS13, REC_TYPE_CHANGE_CIPHER_SPEC, MSG_CB_CCS_BODY},
    /* Server writes the encrypted flight: EncryptedExtensions | Certificate | CertificateVerify | Finished */
    {1, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_APP},
    {1, HITLS_VERSION_TLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, ENCRYPTED_EXTENSIONS},
    {1, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_APP},
    {1, HITLS_VERSION_TLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, CERTIFICATE},
    {1, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_APP},
    {1, HITLS_VERSION_TLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, CERTIFICATE_VERIFY},
    {1, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_APP},
    {1, HITLS_VERSION_TLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, FINISHED},
    /* Server reads the CCS record of the client for middlebox compatibility */
    {0, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_CHANGE_CIPHER_SPEC},
    {0, HITLS_VERSION_TLS13, REC_TYPE_CHANGE_CIPHER_SPEC, MSG_CB_CCS_BODY},
    /* Server reads the client Finished: record header, inner content type, then the handshake message */
    {0, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_APP},
    {0, HITLS_VERSION_TLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, FINISHED},
    /* Server reads application data: record header, then inner content type */
    {0, HITLS_VERSION_TLS12, RECORD_HEADER, REC_TYPE_APP},
    {0, HITLS_VERSION_TLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_APP},
};

/* Number of client rows at the head of g_msgCbExpectTable, i.e. the position of the separator row */
static uint32_t UT_MsgCbClientRowNum(void)
{
    const uint32_t tableRowNum = (uint32_t)(sizeof(g_msgCbExpectTable) / sizeof(MsgCbExpectItem));
    for (uint32_t i = 0; i < tableRowNum; i++) {
        if (g_msgCbExpectTable[i].writePoint == MSG_CB_TABLE_SPLIT) {
            return i;
        }
    }
    return tableRowNum;
}

/**
 * @test  UT_TLS_CFG_SetMsgCb_FUNC_TC001
 * @title  Check the complete msg callback sequence of the TLS1.3 handshake read/write messages and
 *         the application data phase on both ends: each record reports RECORD_HEADER first,
 *         encrypted records report RECORD_INNER_CONTENT_TYPE next, and the message payload is
 *         reported last.
 * @precon  nan
 * @brief
 * 1. Create TLS1.3 client and server configs, stop the server from sending NewSessionTicket so the
 *    sequence is deterministic, and set msg callback and arg on both ends. (Expected result 1)
 * 2. Establish a TLS1.3 connection, so every handshake record written and read by both ends is
 *    reported by the callbacks. (Expected result 2)
 * 3. Client writes application data and server reads it. (Expected result 3)
 * 4. Check both recorders against the single expected table: the client rows list every record the
 *    client writes and reads, the server rows list the server side. (Expected result 4)
 * @expect
 * 1. HITLS_CFG_SetMsgCb and HITLS_CFG_SetMsgCbArg return HITLS_SUCCESS
 * 2. FRAME_CreateConnection returns HITLS_SUCCESS
 * 3. HITLS_Write and HITLS_Read return HITLS_SUCCESS and the application data matches
 * 4. Each recorder matches its section of the table row by row, with no extra callback
 */
/* BEGIN_CASE */
void UT_TLS_CFG_SetMsgCb_FUNC_TC001(void)
{
    FRAME_Init();
    HITLS_Config *clientConfig = NULL;
    HITLS_Config *serverConfig = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    MsgCbSeqRecorder clientRecorder = {0, {{0, 0, 0, 0}}};
    MsgCbSeqRecorder serverRecorder = {0, {{0, 0, 0, 0}}};
    const uint8_t appMsg[] = "msg cb app data";
    uint32_t written = 0;
    uint32_t readLen = 0;
    uint8_t readBuf[sizeof(appMsg)] = {0};
    const uint32_t tableRowNum = (uint32_t)(sizeof(g_msgCbExpectTable) / sizeof(MsgCbExpectItem));
    const uint32_t clientRowNum = UT_MsgCbClientRowNum();
    const uint32_t serverRowNum = tableRowNum - clientRowNum - 1; /* -1: separator row */

    clientConfig = HITLS_CFG_NewTLS13Config();
    serverConfig = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(clientConfig != NULL);
    ASSERT_TRUE(serverConfig != NULL);

    /* Stop the server from sending NewSessionTicket so the recorded sequence is deterministic */
    ASSERT_EQ(HITLS_CFG_SetTicketNums(serverConfig, 0), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_CFG_SetMsgCb(clientConfig, UT_MsgCbSeqCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMsgCbArg(clientConfig, &clientRecorder), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMsgCb(serverConfig, UT_MsgCbSeqCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMsgCbArg(serverConfig, &serverRecorder), HITLS_SUCCESS);

    client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Client writes application data, server reads it */
    ASSERT_EQ(HITLS_Write(client->ssl, appMsg, sizeof(appMsg) - 1, &written), HITLS_SUCCESS);
    ASSERT_EQ(written, sizeof(appMsg) - 1);
    FRAME_TrasferMsgBetweenLink(client, server);
    ASSERT_EQ(HITLS_Read(server->ssl, readBuf, sizeof(readBuf), &readLen), HITLS_SUCCESS);
    ASSERT_EQ(readLen, sizeof(appMsg) - 1);
    ASSERT_TRUE(memcmp(readBuf, appMsg, readLen) == 0);

    /* Both recorders must match their section of the single expected table exactly. The row
     * counts make sure that no callback, e.g. NewSessionTicket, is left unverified. */
    ASSERT_EQ(clientRecorder.num, clientRowNum);
    ASSERT_TRUE(UT_MsgCbCheckTable(&clientRecorder, g_msgCbExpectTable, clientRowNum));
    ASSERT_EQ(serverRecorder.num, serverRowNum);
    ASSERT_TRUE(UT_MsgCbCheckTable(&serverRecorder, &g_msgCbExpectTable[clientRowNum + 1], serverRowNum));

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* Position of the separator row of one expected table */
static uint32_t UT_MsgCbFindTableSplit(const MsgCbExpectItem *table, uint32_t tableRowNum)
{
    for (uint32_t i = 0; i < tableRowNum; i++) {
        if (table[i].writePoint == MSG_CB_TABLE_SPLIT) {
            return i;
        }
    }
    return tableRowNum;
}

/*
 * The one and only expected table of UT_TLS_CFG_SetMsgCb_FUNC_TC002. It lists every msg callback
 * of a DTLS1.3 connection on both ends, so the handshake records, the deferred-send repeats of
 * the server flight, the ACK record and the application data phase are fully covered by one table.
 * Version semantics (RFC 9147 4):
 *   - read RECORD_HEADER callbacks report the record layer version: legacy headers carry
 *     DTLS1.2 (0xFEFD) on the wire, and the 5-byte unified header has no version field at
 *     all, so the layer marks it with the DTLS1.3 version (0xFEFC);
 *   - read content callbacks (inner content types and message payloads) report the negotiated
 *     DTLS1.3 version, and so do write message payloads and the ACK record body; write header
 *     and inner content callbacks report the legacy DTLS1.2 version the record carries
 *     (0xFEFD), whatever the header style is;
 *   - encrypted records (epoch > 0) use the 5-byte unified header and report
 *     RECORD_INNER_CONTENT_TYPE between the header and the payload.
 * Each record of the encrypted server flight is reported twice by the write-side callbacks: the
 * record layer serializes the record and hands it to the IO, but the send makes no progress while
 * the peer has not taken over the previous record yet, so the handshake layer re-sends the same
 * handshake message and the record layer serializes it again with the same record number (the
 * record number advances only after a successful send). The re-sent record is the one that goes
 * out, so the peer reports every received record exactly once. The handshake payload callback
 * fires once per handshake-layer send, right after the transmitted record is serialized.
 */
static const MsgCbExpectItem g_msgCbDtls13ExpectTable[] = {
    /* ==== client section: every record the client writes and reads ==== */
    /* Client writes ClientHello: record header (legacy version DTLS1.2), then the handshake message */
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, CLIENT_HELLO},
    /* Client reads ServerHello */
    {0, HITLS_VERSION_DTLS12, RECORD_HEADER, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, SERVER_HELLO},
    /* Client reads the encrypted server flight: EncryptedExtensions | Certificate |
     * CertificateVerify | Finished, each with a unified header, an inner content type and
     * the handshake message */
    {0, HITLS_VERSION_DTLS13, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {0, HITLS_VERSION_DTLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, ENCRYPTED_EXTENSIONS},
    {0, HITLS_VERSION_DTLS13, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {0, HITLS_VERSION_DTLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, CERTIFICATE},
    {0, HITLS_VERSION_DTLS13, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {0, HITLS_VERSION_DTLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, CERTIFICATE_VERIFY},
    {0, HITLS_VERSION_DTLS13, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {0, HITLS_VERSION_DTLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, FINISHED},
    /* Client writes Finished: unified header, inner content type (legacy version), then the
     * handshake message (negotiated version) */
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {1, HITLS_VERSION_DTLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, FINISHED},
    /* Client reads the ACK record the server sent after processing the client Finished:
     * unified header, inner content type, then the ACK record body with the negotiated
     * version, like the server's own write ACK rows below */
    {0, HITLS_VERSION_DTLS13, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E3},
    {0, HITLS_VERSION_DTLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_ACK},
    {0, HITLS_VERSION_DTLS13, REC_TYPE_ACK, 0},
    /* Client writes application data: unified header, then inner content type */
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E3},
    {1, HITLS_VERSION_DTLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_APP},
    /* Separator row between the client rows and the server rows, never matched */
    {MSG_CB_TABLE_SPLIT, 0, 0, 0},
    /* ==== server section: every record the server writes and reads ==== */
    /* Server reads ClientHello: record header (legacy version DTLS1.2), then the handshake message */
    {0, HITLS_VERSION_DTLS12, RECORD_HEADER, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, CLIENT_HELLO},
    /* Server writes ServerHello */
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, SERVER_HELLO},
    /* Server writes the encrypted flight EE | Certificate | CertificateVerify | Finished. Every
     * record is serialized twice (see the table comment above): the first send is deferred while
     * the peer has not taken over the previous record, the re-sent record with the same record
     * number is transmitted, and the handshake payload callback fires once after it. */
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {1, HITLS_VERSION_DTLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {1, HITLS_VERSION_DTLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, ENCRYPTED_EXTENSIONS},
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {1, HITLS_VERSION_DTLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {1, HITLS_VERSION_DTLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, CERTIFICATE},
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {1, HITLS_VERSION_DTLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {1, HITLS_VERSION_DTLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, CERTIFICATE_VERIFY},
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {1, HITLS_VERSION_DTLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {1, HITLS_VERSION_DTLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {1, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, FINISHED},
    /* Server reads the client Finished */
    {0, HITLS_VERSION_DTLS13, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E2},
    {0, HITLS_VERSION_DTLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_HANDSHAKE},
    {0, HITLS_VERSION_DTLS13, REC_TYPE_HANDSHAKE, FINISHED},
    /* Server writes the ACK record: unified header, inner content type, then the ACK record
     * body with the negotiated version */
    {1, HITLS_VERSION_DTLS12, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E3},
    {1, HITLS_VERSION_DTLS12, RECORD_INNER_CONTENT_TYPE, REC_TYPE_ACK},
    {1, HITLS_VERSION_DTLS13, REC_TYPE_ACK, 0},
    /* Server reads application data: unified header, then inner content type */
    {0, HITLS_VERSION_DTLS13, RECORD_HEADER, MSG_CB_DTLS13_UNI_HEADER_E3},
    {0, HITLS_VERSION_DTLS13, RECORD_INNER_CONTENT_TYPE, REC_TYPE_APP},
};

/**
 * @test  UT_TLS_CFG_SetMsgCb_FUNC_TC002
 * @title  Check the complete msg callback sequence of the DTLS1.3 handshake, the ACK record and
 *         the application data phase on both ends: read RECORD_HEADER callbacks report the
 *         record layer version (legacy headers carry DTLS1.2 on the wire, the unified header
 *         has no version field and is marked DTLS1.3), read content callbacks report the
 *         negotiated DTLS1.3 version, write header and inner callbacks report the legacy
 *         version, and write message payloads and the ACK record body report the negotiated
 *         version.
 * @precon  nan
 * @brief
 * 1. Create DTLS1.3 client and server configs, stop the server from sending NewSessionTicket so
 *    the sequence is deterministic, and set msg callback and arg on both ends. (Expected result 1)
 * 2. Establish a DTLS1.3 connection over UDP, so every handshake record written and read by both
 *    ends is reported by the callbacks. (Expected result 2)
 * 3. Client writes application data and server reads it. (Expected result 3)
 * 4. Check both recorders against the single expected table: the client rows list every record
 *    the client writes and reads, the server rows list the server side. (Expected result 4)
 * @expect
 * 1. HITLS_CFG_SetMsgCb and HITLS_CFG_SetMsgCbArg return HITLS_SUCCESS
 * 2. FRAME_CreateConnection returns HITLS_SUCCESS
 * 3. HITLS_Write and HITLS_Read return HITLS_SUCCESS and the application data matches
 * 4. Each recorder matches its section of the table row by row, with no extra callback
 */
/* BEGIN_CASE */
void UT_TLS_CFG_SetMsgCb_FUNC_TC002(void)
{
    FRAME_Init();
    HITLS_Config *clientConfig = NULL;
    HITLS_Config *serverConfig = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    MsgCbSeqRecorder clientRecorder = {0, {{0, 0, 0, 0}}};
    MsgCbSeqRecorder serverRecorder = {0, {{0, 0, 0, 0}}};
    const uint8_t appMsg[] = "msg cb dtls13 app data";
    uint32_t written = 0;
    uint32_t readLen = 0;
    uint8_t readBuf[sizeof(appMsg)] = {0};
    const uint32_t tableRowNum = (uint32_t)(sizeof(g_msgCbDtls13ExpectTable) / sizeof(MsgCbExpectItem));
    const uint32_t clientRowNum = UT_MsgCbFindTableSplit(g_msgCbDtls13ExpectTable, tableRowNum);
    const uint32_t serverRowNum = tableRowNum - clientRowNum - 1; /* -1: separator row */

    clientConfig = HITLS_CFG_NewDTLS13Config();
    serverConfig = HITLS_CFG_NewDTLS13Config();
    ASSERT_TRUE(clientConfig != NULL);
    ASSERT_TRUE(serverConfig != NULL);

    /* Stop the server from sending NewSessionTicket so the recorded sequence is deterministic */
    ASSERT_EQ(HITLS_CFG_SetTicketNums(serverConfig, 0), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_CFG_SetMsgCb(clientConfig, UT_MsgCbSeqCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMsgCbArg(clientConfig, &clientRecorder), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMsgCb(serverConfig, UT_MsgCbSeqCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMsgCbArg(serverConfig, &serverRecorder), HITLS_SUCCESS);

    client = FRAME_CreateLink(clientConfig, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(serverConfig, BSL_UIO_UDP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Client writes application data, server reads it */
    ASSERT_EQ(HITLS_Write(client->ssl, appMsg, sizeof(appMsg) - 1, &written), HITLS_SUCCESS);
    ASSERT_EQ(written, sizeof(appMsg) - 1);
    FRAME_TrasferMsgBetweenLink(client, server);
    ASSERT_EQ(HITLS_Read(server->ssl, readBuf, sizeof(readBuf), &readLen), HITLS_SUCCESS);
    ASSERT_EQ(readLen, sizeof(appMsg) - 1);
    ASSERT_TRUE(memcmp(readBuf, appMsg, readLen) == 0);

    /* Both recorders must match their section of the single expected table exactly. The row
     * counts make sure that no callback, e.g. NewSessionTicket or ACK, is left unverified. */
    ASSERT_EQ(clientRecorder.num, clientRowNum);
    ASSERT_TRUE(UT_MsgCbCheckTable(&clientRecorder, g_msgCbDtls13ExpectTable, clientRowNum));
    ASSERT_EQ(serverRecorder.num, serverRowNum);
    ASSERT_TRUE(UT_MsgCbCheckTable(&serverRecorder, &g_msgCbDtls13ExpectTable[clientRowNum + 1], serverRowNum));

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test  UT_TLS_CFG_SETTMPDH_FUNC_TC001
* @title  Set tmpdhkey. The link setup status varies according to the security level.
* @precon  nan
* @brief
* 1. Set the RSA certificate and algorithm suite.
* 2. Set the dh key to not follow the certificate, and set the tmpdh key with 80 security bits.
* 3. Set the security level to 0 and set up a link.
* 4. Set the security level to 2 and set up a link.
* @expect
* 1. The setting is successful.
* 2. The setting is successful.
* 3. The link is set up successfully.
* 4. The link fails to be set up.
@ */
/* BEGIN_CASE */
void UT_TLS_CFG_SETTMPDH_FUNC_TC001(int level)
{
    (void)level;
    FRAME_Init();
    HITLS_Config *clientConfig = NULL;
    HITLS_Config *serverConfig = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_CRYPT_Key *key = NULL;
    uint16_t pfsCipherSuites[] = {HITLS_DHE_RSA_WITH_AES_128_GCM_SHA256};

    clientConfig = HITLS_CFG_NewTLS12Config();
    serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL);
    ASSERT_TRUE(serverConfig != NULL);

    ASSERT_TRUE(HiTLS_X509_LoadCertAndKey(clientConfig, RSA_SHA_CA_PATH, RSA_SHA_CHAIN_PATH,
                RSA_SHA256_EE_PATH3, NULL, RSA_SHA256_PRIV_PATH3,NULL) == HITLS_SUCCESS);
    ASSERT_TRUE(HiTLS_X509_LoadCertAndKey(serverConfig, RSA_SHA_CA_PATH, RSA_SHA_CHAIN_PATH,
                RSA_SHA256_EE_PATH3, NULL, RSA_SHA256_PRIV_PATH3,NULL) == HITLS_SUCCESS);

    ASSERT_TRUE(HITLS_CFG_SetCipherSuites(clientConfig, pfsCipherSuites, sizeof(pfsCipherSuites) / sizeof(uint16_t)) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_SetCipherSuites(serverConfig, pfsCipherSuites, sizeof(pfsCipherSuites) / sizeof(uint16_t)) == HITLS_SUCCESS);

    HITLS_CFG_SetDhAutoSupport(serverConfig, false);
    int32_t secBits = 80;
    key = HITLS_CRYPT_GenerateDhKeyBySecbits(LIBCTX_FROM_CONFIG(serverConfig), ATTRIBUTE_FROM_CONFIG(serverConfig),
        serverConfig, secBits);
    HITLS_CFG_SetTmpDh(serverConfig, key);
    key = NULL;
    HITLS_CFG_SetSecurityLevel(serverConfig, level);
    HITLS_CFG_SetSecurityLevel(clientConfig, level);
    FRAME_CertInfo certInfo = {0, 0, 0, 0, 0, 0};
    client = FRAME_CreateLinkWithCert(clientConfig, BSL_UIO_TCP, &certInfo);
    server = FRAME_CreateLinkWithCert(serverConfig, BSL_UIO_TCP, &certInfo);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);

    if (level > 1) {
        ASSERT_EQ(FRAME_CreateConnection(client, server, false, TRY_SEND_SERVER_KEY_EXCHANGE), HITLS_SUCCESS);
        FRAME_TrasferMsgBetweenLink(server, client);
        HITLS_Connect(client->ssl);
        ASSERT_EQ(HITLS_Accept(server->ssl) , HITLS_MSG_HANDLE_ERR_GET_DH_KEY);
    } else {
        ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    }
EXIT:
    SAL_CRYPT_FreeDhKey(key);
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test  UT_TLS_CFG_SET_POSTHANDSHAKEAUTHSUPPORT_API_TC001
*
* @title Test the HITLS_SetPostHandshakeAuthSupport interface.
*
* @brief
* 1. The default value of the TLS connection handle isSupportPostHandshakeAuth is fasle. Expected result 1。
* 2. Run the HITLS_SetPostHandshakeAuthSupport command to set a handle. The value of isSupportPostHandshakeAuth is true.
* Expected result 2.
* @expect
* 1.  isSupportPostHandshakeAuth is false.
* 2.  isSupportPostHandshakeAuth is true.
@*/
/* BEGIN_CASE */
void UT_TLS_CFG_SET_POSTHANDSHAKEAUTHSUPPORT_API_TC001(int tlsVersion)
{
    HitlsInit();
    HITLS_Config *tlsConfig = GetHitlsConfigViaVersion(tlsVersion);
    ASSERT_TRUE(tlsConfig != NULL);

    HITLS_Ctx *ctx = HITLS_New(tlsConfig);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_TRUE(ctx->config.tlsConfig.isSupportPostHandshakeAuth == false);

    int ret = HITLS_SetPostHandshakeAuthSupport(ctx, true);
    ASSERT_TRUE(ret == HITLS_SUCCESS);
    ASSERT_TRUE(ctx->config.tlsConfig.isSupportPostHandshakeAuth == true);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    HITLS_Free(ctx);
}
/* END_CASE */

/** @
* @test  UT_TLS_CFG_GET_SECURE_RENEGOTIATIONSUPPORET_FUNC_TC001
* @title  HITLS_GetSecureRenegotationSupport The client does not support security renegotiation,
*         but the server supports security renegotiation. Obtains whether security renegotiation is supported.
* @precon  nan
* @brief HITLS_GetSecureRenegotationSupport
* 1. Transfer an empty TLS connection handle. Expected result 1.
* 2. Transfer the non-empty TLS connection handle information and leave isSecureRenegotiation blank. Expected result 1.
* 3. Transfer the non-empty TLS connection handle information. The isSecureRenegotiation parameter is not empty.
*    Expected result 2.
* @expect
*   1. Returns HITLS_NULL_INPUT
*   2. Returns HITLS_SUCCES
@ */

/* BEGIN_CASE */
void UT_TLS_CFG_GET_SECURE_RENEGOTIATIONSUPPORET_API_TC001(void)
{
    HitlsInit();
    HITLS_Config *config = NULL;
    HITLS_Ctx *ctx = NULL;
    bool isSecureRenegotiation = false;
    ASSERT_TRUE(HITLS_GetSecureRenegotiationSupport(NULL, &isSecureRenegotiation) == HITLS_NULL_INPUT);

    config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    ctx = HITLS_New(config);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(HITLS_GetSecureRenegotiationSupport(ctx, NULL) == HITLS_NULL_INPUT);
    ASSERT_TRUE(HITLS_GetSecureRenegotiationSupport(ctx, &isSecureRenegotiation) == HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    HITLS_Free(ctx);
}
/* END_CASE */

/** @
* @test UT_TLS_CFG_SET_GET_DHAUTOSUPPORT_FUNC_TC001
* @title Test the HITLS_SetDhAutoSupport and HITLS_CFG_GetDhAutoSupport interfaces.
* @precon nan
* @brief
* 1. Invoke the HITLS_CFG_SetDhAutoSupport interface to set the parameter to false. Expected result 1 is obtained.
* 2. Establish a connection. Expected result 2 is obtained.
* @expect
* 1. The setting is successful.
* 2. connection establishment fails.
@ */
/* BEGIN_CASE */
void UT_TLS_CFG_SET_GET_DHAUTOSUPPORT_FUNC_TC001(void)
{
    FRAME_Init();
    HITLS_Config *clientConfig = NULL;
    HITLS_Config *serverConfig = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    uint16_t pfsCipherSuites[] = {HITLS_DHE_RSA_WITH_AES_128_GCM_SHA256};

    clientConfig = HITLS_CFG_NewTLS12Config();
    serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL);
    ASSERT_TRUE(serverConfig != NULL);

    ASSERT_TRUE(HiTLS_X509_LoadCertAndKey(clientConfig, RSA_SHA_CA_PATH, RSA_SHA_CHAIN_PATH,
                RSA_SHA256_EE_PATH3, NULL, RSA_SHA256_PRIV_PATH3,NULL) == HITLS_SUCCESS);
    ASSERT_TRUE(HiTLS_X509_LoadCertAndKey(serverConfig, RSA_SHA_CA_PATH, RSA_SHA_CHAIN_PATH,
                RSA_SHA256_EE_PATH3, NULL, RSA_SHA256_PRIV_PATH3,NULL) == HITLS_SUCCESS);

    ASSERT_TRUE(HITLS_CFG_SetCipherSuites(clientConfig, pfsCipherSuites, sizeof(pfsCipherSuites) / sizeof(uint16_t)) ==
        HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_SetCipherSuites(serverConfig, pfsCipherSuites, sizeof(pfsCipherSuites) / sizeof(uint16_t)) ==
        HITLS_SUCCESS);

    HITLS_CFG_SetDhAutoSupport(serverConfig, false);

    FRAME_CertInfo certInfo = {0, 0, 0, 0, 0, 0};
    client = FRAME_CreateLinkWithCert(clientConfig, BSL_UIO_TCP, &certInfo);
    server = FRAME_CreateLinkWithCert(serverConfig, BSL_UIO_TCP, &certInfo);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    FRAME_TrasferMsgBetweenLink(client, server);
    ASSERT_EQ(HITLS_Accept(server->ssl), HITLS_MSG_HANDLE_CIPHER_SUITE_ERR);
    FRAME_TrasferMsgBetweenLink(server, client);
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_UNEXPECT_MSG);
EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

STUB_DEFINE_RET3(int32_t, BSL_LIST_AddElement, BslList *, void *, BslListPosition);
int32_t STUB_BSL_LIST_AddElement(BslList *pList, void *pData, BslListPosition enPosition)
{
    (void)pList;
    (void)pData;
    (void)enPosition;
    return BSL_INVALID_ARG;
}

/* BEGIN_CASE */
void SDV_HiTLS_LIST_ADD_CERT_FAIL_TC001(void)
{
    FRAME_Init();
    HITLS_Ctx *ctx = NULL;
    char certChainFile[] = "../testdata/tls/certificate/der/rsa_sha/inter-3072.der";
    char certeeFile[] = "../testdata/tls/certificate/der/rsa_sha/end-sha256.der";
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    HITLS_CERT_X509 *certChain = HITLS_CFG_ParseCert(config, (const uint8_t *)certChainFile,
        strlen(certChainFile) + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_ASN1);
    HITLS_CERT_X509 *certee = HITLS_CFG_ParseCert(config, (const uint8_t *)certeeFile,
        strlen(certeeFile) + 1, TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_ASN1);
    ASSERT_TRUE(certChain != NULL);
    ASSERT_TRUE(certee != NULL);

    ASSERT_TRUE(HITLS_CFG_SetCertificate(config, certee, false) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_CFG_AddChainCert(config, certChain, false) == HITLS_SUCCESS);

    ctx = HITLS_New(config);
    ASSERT_TRUE(ctx != NULL);

    CERT_Pair *certPair = NULL;
    CERT_MgrCtx *mgrCtx = ctx->config.tlsConfig.certMgrCtx;
    int32_t ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)mgrCtx->currentCertKeyType, (uintptr_t *)&certPair);
    ASSERT_NE(certPair, NULL);
    STUB_REPLACE(BSL_LIST_AddElement, STUB_BSL_LIST_AddElement);
    ret = SAL_CERT_VerifyCertChain(ctx, certPair, false);
    ASSERT_TRUE(ret == HITLS_CERT_ERR_VERIFY_CERT_CHAIN);

EXIT:
    STUB_RESTORE(BSL_LIST_AddElement);
    HITLS_CFG_FreeConfig(config);
    HITLS_Free(ctx);
}
/* END_CASE */