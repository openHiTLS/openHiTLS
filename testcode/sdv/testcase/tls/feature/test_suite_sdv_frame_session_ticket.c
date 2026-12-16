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

#include "frame_tls.h"
#include "frame_io.h"
#include "frame_link.h"
#include "simulate_io.h"
#include "session.h"
#include "tls.h"
#include "hitls.h"
#include "hitls_error.h"
#include "hitls_config.h"
#include "hitls_cert.h"
#include "hitls_alpn.h"
#include "cert_method.h"
#include "hlt_type.h"
#include "hitls_crypt_init.h"
#include "session_type.h"
#include "session_mgr.h"
#include "bsl_sal.h"
#include "bsl_err.h"
#include "bsl_errno.h"
#include "bsl_bytes.h"
#include "bsl_list.h"
#include "tlv.h"
#include "crypt.h"
#include "hitls_session.h"
#include "stub_utils.h"
#include "session_enc.h"
#ifdef HITLS_TLS_MTC
#include "hitls_pki_mtc.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_x509.h"
#include "hitls_pki_errno.h"
#include "hitls_debug.h"
#include "bsl_asn1.h"
#include "bsl_base64.h"
#include "bsl_err_internal.h"
#include "crypt_algid.h"
#include "crypt_errno.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_codecs.h"
#include "sal_file.h"
#include "cert.h"
#include "cert_mgr.h"
#include "config.h"
#include "hitls_x509_adapt.h"
#include "hs.h"
#include "hs_ctx.h"
#include "hs_extensions.h"
#include "pack.h"
#include "pack_extensions.h"
#include "parse_extensions.h"
#include "parse_msg.h"
#endif
/* END_HEADER */

static int32_t ServernameCbErrOK(HITLS_Ctx *ctx, int *alert, void *arg)
{
    (void)ctx;
    (void)alert;
    (void)arg;

    return HITLS_ACCEPT_SNI_ERR_OK;
}

static void SetSessionTicketTlsFrameType(FRAME_Type *frameType, uint16_t version, HS_MsgType handshakeType)
{
    frameType->versionType = version;
    frameType->recordType = REC_TYPE_HANDSHAKE;
    frameType->handshakeType = handshakeType;
    frameType->keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType->transportType = BSL_UIO_TCP;
}

static int32_t ConfigStatefulSessionResume(HITLS_Config *config)
{
    int32_t ret = HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_BOTH);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ret = HITLS_CFG_SetSessionTicketSupport(config, false);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    return HITLS_CFG_SetTicketNums(config, 0);
}

static HITLS_Config *NewTls12AndTls13Config(void)
{
    HITLS_Config *config = HITLS_CFG_NewTLSConfig();
    if (config == NULL) {
        return NULL;
    }
    if (HITLS_CFG_SetVersion(config, HITLS_VERSION_TLS12, HITLS_VERSION_TLS13) != HITLS_SUCCESS ||
        ConfigStatefulSessionResume(config) != HITLS_SUCCESS) {
        HITLS_CFG_FreeConfig(config);
        return NULL;
    }
    return config;
}

static int32_t PrepareTls12Session(HITLS_Config *clientConfig, HITLS_Config *serverConfig,
    HITLS_Session **session, uint8_t *sessionId, uint32_t *sessionIdSize)
{
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    int32_t ret = ConfigStatefulSessionResume(clientConfig);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ret = ConfigStatefulSessionResume(serverConfig);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    if (client == NULL) {
        return HITLS_INTERNAL_EXCEPTION;
    }
    server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    if (server == NULL) {
        FRAME_FreeLink(client);
        return HITLS_INTERNAL_EXCEPTION;
    }

    ret = FRAME_CreateConnection(client, server, false, HS_STATE_BUTT);
    if (ret == HITLS_SUCCESS) {
        *session = HITLS_GetDupSession(client->ssl);
        if (*session == NULL) {
            ret = HITLS_INTERNAL_EXCEPTION;
        }
    }
    if (ret == HITLS_SUCCESS) {
        *sessionIdSize = HITLS_SESSION_ID_MAX_SIZE;
        ret = HITLS_SESS_GetSessionId(*session, sessionId, sessionIdSize);
    }

    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    return ret;
}

static int32_t ParseBufferedHandshakeMsg(FRAME_LinkObj *link, bool isRecvMsg, uint16_t version,
    HS_MsgType handshakeType, FRAME_Msg *frameMsg)
{
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(link->io);
    if (ioUserData == NULL) {
        return HITLS_NULL_INPUT;
    }

    FrameMsg *msg = isRecvMsg ? &ioUserData->recMsg : &ioUserData->sndMsg;
    if (msg->len == 0) {
        return HITLS_INTERNAL_EXCEPTION;
    }

    FRAME_Type frameType = {0};
    uint32_t parseLen = 0;
    SetSessionTicketTlsFrameType(&frameType, version, handshakeType);
    return FRAME_ParseMsg(&frameType, msg->msg, msg->len, frameMsg, &parseLen);
}

static bool ClientHelloHasSupportedVersion(const FRAME_ClientHelloMsg *clientHello, uint16_t version)
{
    if (clientHello->supportedVersion.exState == MISSING_FIELD ||
        clientHello->supportedVersion.exData.data == NULL) {
        return false;
    }
    for (uint32_t i = 0; i < clientHello->supportedVersion.exData.size; i++) {
        if (clientHello->supportedVersion.exData.data[i] == version) {
            return true;
        }
    }
    return false;
}

static bool FrameSessionIdEquals(const FRAME_Integer *size, const FRAME_Array8 *sessionId,
    const uint8_t *expected, uint32_t expectedSize)
{
    return size->data == expectedSize && sessionId->data != NULL && sessionId->size == expectedSize &&
        memcmp(sessionId->data, expected, expectedSize) == 0;
}

static int32_t CheckNegotiatedVersionAndResume(FRAME_LinkObj *client, uint16_t expectedVersion, bool expectedResume)
{
    uint16_t version = 0;
    bool isReused = false;
    int32_t ret = HITLS_GetNegotiatedVersion(client->ssl, &version);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    if (version != expectedVersion) {
        return HITLS_INTERNAL_EXCEPTION;
    }
    ret = HITLS_IsSessionReused(client->ssl, &isReused);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    return isReused == expectedResume ? HITLS_SUCCESS : HITLS_INTERNAL_EXCEPTION;
}

static HITLS_Session *g_lowVersionResumeSession = NULL;

static HITLS_Session *LowVersionResumeSessionGetCb(HITLS_Ctx *ctx, const uint8_t *data, int32_t len, int32_t *copy)
{
    (void)ctx;
    if (g_lowVersionResumeSession == NULL || data == NULL || len <= 0 || copy == NULL) {
        return NULL;
    }

    uint8_t sessionId[HITLS_SESSION_ID_MAX_SIZE] = {0};
    uint32_t sessionIdSize = sizeof(sessionId);
    if (HITLS_SESS_GetSessionId(g_lowVersionResumeSession, sessionId, &sessionIdSize) != HITLS_SUCCESS ||
        sessionIdSize != (uint32_t)len || memcmp(sessionId, data, sessionIdSize) != 0) {
        return NULL;
    }

    *copy = 1;
    return g_lowVersionResumeSession;
}

/** @
* @test     UT_TLS12_RESUME_FUNC_TC001
* @title    Test the session resume of tls12.
*
* @brief    1. at first handshake, config serverName, and sessionidCtx. Expect result 1
            2. at second handshake, Expect result 2
* @expect   1. connect success
            2. resume success
@ */
/* BEGIN_CASE */
void UT_TLS12_RESUME_FUNC_TC001()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();

    HITLS_CFG_SetServerName(config, (uint8_t *)"www.test.com", (uint32_t)strlen((char *)"www.test.com"));
    HITLS_CFG_SetServerNameCb(config, ServernameCbErrOK);

    char *sessionIdCtx1 = "123456789";
    ASSERT_EQ(HITLS_CFG_SetSessionIdCtx(config, (const uint8_t *)sessionIdCtx1, strlen(sessionIdCtx1)), HITLS_SUCCESS);

    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    HITLS_Session *clientSession = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(clientSession != NULL);

    FRAME_FreeLink(client);
    client = NULL;
    FRAME_FreeLink(server);
    server = NULL;

    client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    ASSERT_EQ(HITLS_SetSession(client->ssl, clientSession), HITLS_SUCCESS);

    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    bool isReused = false;
    ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &isReused), HITLS_SUCCESS);
    ASSERT_EQ(isReused, true);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(clientSession);
}
/* END_CASE */

/** @
* @test     SDV_TLS_SESSION_RESUME_TLS13_TLS12_DOWNGRADE_FUNC_TC001
* @title    TLS1.3/TLS1.2 client sends TLS1.2 session id without PSK extension.
* @brief    1. Establish a TLS1.2-only stateful session.
*           2. Create a TLS1.3/TLS1.2 client and set the TLS1.2 session.
*           3. Stop after the second ClientHello reaches the server.
*           4. Parse ClientHello.
* @expect   1. ClientHello carries the previous TLS1.2 session id.
*           2. ClientHello does not carry the pre_shared_key extension.
*           3. ClientHello supported_versions contains TLS1.2 and TLS1.3.
@ */
/* BEGIN_CASE */
void SDV_TLS_SESSION_RESUME_TLS13_TLS12_DOWNGRADE_FUNC_TC001(void)
{
    FRAME_Init();
    HITLS_Config *tls12ClientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *tls12ServerConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *resumeClientConfig = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Session *session = NULL;
    FRAME_Msg clientHelloMsg = {0};
    FRAME_Type clientHelloType = {0};
    uint8_t sessionId[HITLS_SESSION_ID_MAX_SIZE] = {0};
    uint32_t sessionIdSize = sizeof(sessionId);
    ASSERT_TRUE(tls12ClientConfig != NULL && tls12ServerConfig != NULL);
    SetSessionTicketTlsFrameType(&clientHelloType, HITLS_VERSION_TLS13, CLIENT_HELLO);

    ASSERT_EQ(PrepareTls12Session(tls12ClientConfig, tls12ServerConfig, &session, sessionId, &sessionIdSize),
        HITLS_SUCCESS);
    ASSERT_TRUE(sessionIdSize > 0);

    resumeClientConfig = NewTls12AndTls13Config();
    ASSERT_TRUE(resumeClientConfig != NULL);
    client = FRAME_CreateLink(resumeClientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(tls12ServerConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    ASSERT_EQ(HITLS_SetSession(client->ssl, session), HITLS_SUCCESS);

    ASSERT_EQ(FRAME_CreateConnection(client, server, false, TRY_RECV_CLIENT_HELLO), HITLS_SUCCESS);
    ASSERT_EQ(ParseBufferedHandshakeMsg(server, true, HITLS_VERSION_TLS13, CLIENT_HELLO, &clientHelloMsg),
        HITLS_SUCCESS);

    FRAME_ClientHelloMsg *clientHello = &clientHelloMsg.body.hsMsg.body.clientHello;
    ASSERT_TRUE(FrameSessionIdEquals(&clientHello->sessionIdSize, &clientHello->sessionId, sessionId, sessionIdSize));
    ASSERT_EQ(clientHello->psks.exState, MISSING_FIELD);
    ASSERT_TRUE(ClientHelloHasSupportedVersion(clientHello, HITLS_VERSION_TLS12));
    ASSERT_TRUE(ClientHelloHasSupportedVersion(clientHello, HITLS_VERSION_TLS13));

EXIT:
    FRAME_CleanMsg(&clientHelloType, &clientHelloMsg);
    HITLS_CFG_FreeConfig(tls12ClientConfig);
    HITLS_CFG_FreeConfig(tls12ServerConfig);
    HITLS_CFG_FreeConfig(resumeClientConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(session);
}
/* END_CASE */

/** @
* @test     SDV_TLS_SESSION_RESUME_TLS13_TLS12_DOWNGRADE_FUNC_TC002
* @title    TLS1.3 ServerHello echoing a TLS1.2 session id continues as a full TLS1.3 handshake.
* @brief    1. Establish a TLS1.2-only stateful session.
*           2. Create a TLS1.3/TLS1.2 client and server.
*           3. Set the TLS1.2 session on the client and stop after ServerHello.
*           4. Parse ServerHello, then continue the handshake.
* @expect   1. ServerHello selects TLS1.3 and echoes the ClientHello session id.
*           2. The handshake completes as TLS1.3.
*           3. The TLS1.2 session is not marked as resumed.
@ */
/* BEGIN_CASE */
void SDV_TLS_SESSION_RESUME_TLS13_TLS12_DOWNGRADE_FUNC_TC002(void)
{
    FRAME_Init();
    HITLS_Config *tls12ClientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *tls12ServerConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *resumeClientConfig = NULL;
    HITLS_Config *resumeServerConfig = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Session *session = NULL;
    FRAME_Msg serverHelloMsg = {0};
    FRAME_Type serverHelloType = {0};
    uint8_t sessionId[HITLS_SESSION_ID_MAX_SIZE] = {0};
    uint32_t sessionIdSize = sizeof(sessionId);
    ASSERT_TRUE(tls12ClientConfig != NULL && tls12ServerConfig != NULL);
    SetSessionTicketTlsFrameType(&serverHelloType, HITLS_VERSION_TLS13, SERVER_HELLO);

    ASSERT_EQ(PrepareTls12Session(tls12ClientConfig, tls12ServerConfig, &session, sessionId, &sessionIdSize),
        HITLS_SUCCESS);
    resumeClientConfig = NewTls12AndTls13Config();
    resumeServerConfig = NewTls12AndTls13Config();
    ASSERT_TRUE(resumeClientConfig != NULL && resumeServerConfig != NULL);

    client = FRAME_CreateLink(resumeClientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(resumeServerConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    ASSERT_EQ(HITLS_SetSession(client->ssl, session), HITLS_SUCCESS);

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, TRY_RECV_SERVER_HELLO), HITLS_SUCCESS);
    ASSERT_EQ(ParseBufferedHandshakeMsg(client, true, HITLS_VERSION_TLS13, SERVER_HELLO, &serverHelloMsg),
        HITLS_SUCCESS);
    FRAME_ServerHelloMsg *serverHello = &serverHelloMsg.body.hsMsg.body.serverHello;
    ASSERT_EQ(serverHello->supportedVersion.data.data, HITLS_VERSION_TLS13);
    ASSERT_TRUE(FrameSessionIdEquals(&serverHello->sessionIdSize, &serverHello->sessionId, sessionId, sessionIdSize));

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckNegotiatedVersionAndResume(client, HITLS_VERSION_TLS13, false), HITLS_SUCCESS);

EXIT:
    FRAME_CleanMsg(&serverHelloType, &serverHelloMsg);
    HITLS_CFG_FreeConfig(tls12ClientConfig);
    HITLS_CFG_FreeConfig(tls12ServerConfig);
    HITLS_CFG_FreeConfig(resumeClientConfig);
    HITLS_CFG_FreeConfig(resumeServerConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(session);
}
/* END_CASE */

/** @
* @test     SDV_TLS_SESSION_RESUME_TLS13_TLS12_DOWNGRADE_FUNC_TC003
* @title    TLS1.2 ServerHello echoing a TLS1.2 session id resumes the TLS1.2 session.
* @brief    1. Establish a TLS1.2-only stateful session.
*           2. Create a TLS1.3/TLS1.2 client and a TLS1.2-only server with the previous cache.
*           3. Set the TLS1.2 session on the client and stop after ServerHello.
*           4. Parse ServerHello, then continue the handshake.
* @expect   1. ServerHello selects TLS1.2 and echoes the ClientHello session id.
*           2. The handshake completes as TLS1.2 session resumption.
@ */
/* BEGIN_CASE */
void SDV_TLS_SESSION_RESUME_TLS13_TLS12_DOWNGRADE_FUNC_TC003(void)
{
    FRAME_Init();
    HITLS_Config *tls12ClientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *tls12ServerConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *resumeClientConfig = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Session *session = NULL;
    FRAME_Msg serverHelloMsg = {0};
    FRAME_Type serverHelloType = {0};
    uint8_t sessionId[HITLS_SESSION_ID_MAX_SIZE] = {0};
    uint32_t sessionIdSize = sizeof(sessionId);
    ASSERT_TRUE(tls12ClientConfig != NULL && tls12ServerConfig != NULL);
    SetSessionTicketTlsFrameType(&serverHelloType, HITLS_VERSION_TLS12, SERVER_HELLO);

    ASSERT_EQ(PrepareTls12Session(tls12ClientConfig, tls12ServerConfig, &session, sessionId, &sessionIdSize),
        HITLS_SUCCESS);
    resumeClientConfig = NewTls12AndTls13Config();
    ASSERT_TRUE(resumeClientConfig != NULL);

    client = FRAME_CreateLink(resumeClientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(tls12ServerConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    ASSERT_EQ(HITLS_SetSession(client->ssl, session), HITLS_SUCCESS);

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, TRY_RECV_SERVER_HELLO), HITLS_SUCCESS);
    ASSERT_EQ(ParseBufferedHandshakeMsg(client, true, HITLS_VERSION_TLS12, SERVER_HELLO, &serverHelloMsg),
        HITLS_SUCCESS);
    FRAME_ServerHelloMsg *serverHello = &serverHelloMsg.body.hsMsg.body.serverHello;
    ASSERT_EQ(serverHello->version.data, HITLS_VERSION_TLS12);
    ASSERT_TRUE(FrameSessionIdEquals(&serverHello->sessionIdSize, &serverHello->sessionId, sessionId, sessionIdSize));

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckNegotiatedVersionAndResume(client, HITLS_VERSION_TLS12, true), HITLS_SUCCESS);

EXIT:
    FRAME_CleanMsg(&serverHelloType, &serverHelloMsg);
    HITLS_CFG_FreeConfig(tls12ClientConfig);
    HITLS_CFG_FreeConfig(tls12ServerConfig);
    HITLS_CFG_FreeConfig(resumeClientConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(session);
}
/* END_CASE */

/** @
* @test     SDV_TLS_SESSION_RESUME_TLS13_TLS12_DOWNGRADE_FUNC_TC005
* @title    TLS1.3/TLS1.2 client resumes TLS1.2 when the new server disables TLS1.3.
* @brief    1. Establish a TLS1.2-only stateful session.
*           2. Create a TLS1.3/TLS1.2 client and a new TLS1.2-only server.
*           3. Provide the previous session through the server session-get callback.
*           4. Set the TLS1.2 session on the client and complete the second handshake.
* @expect   1. The handshake completes as TLS1.2.
*           2. The previous TLS1.2 session is resumed.
@ */
/* BEGIN_CASE */
void SDV_TLS_SESSION_RESUME_TLS13_TLS12_DOWNGRADE_FUNC_TC005(void)
{
    FRAME_Init();
    HITLS_Config *tls12ClientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *tls12ServerConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *resumeClientConfig = NULL;
    HITLS_Config *resumeServerConfig = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Session *session = NULL;
    uint8_t sessionId[HITLS_SESSION_ID_MAX_SIZE] = {0};
    uint32_t sessionIdSize = sizeof(sessionId);
    ASSERT_TRUE(tls12ClientConfig != NULL && tls12ServerConfig != NULL);

    ASSERT_EQ(PrepareTls12Session(tls12ClientConfig, tls12ServerConfig, &session, sessionId, &sessionIdSize),
        HITLS_SUCCESS);
    resumeClientConfig = NewTls12AndTls13Config();
    resumeServerConfig = NewTls12AndTls13Config();
    ASSERT_TRUE(resumeClientConfig != NULL && resumeServerConfig != NULL);
    ASSERT_EQ(HITLS_CFG_SetVersionForbid(resumeServerConfig, TLS13_VERSION_BIT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(resumeServerConfig,
        HITLS_SESS_CACHE_SERVER | HITLS_SESS_DISABLE_INTERNAL_LOOKUP), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionGetCb(resumeServerConfig, LowVersionResumeSessionGetCb), HITLS_SUCCESS);
    g_lowVersionResumeSession = session;

    client = FRAME_CreateLink(resumeClientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(resumeServerConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    ASSERT_EQ(HITLS_SetSession(client->ssl, session), HITLS_SUCCESS);

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckNegotiatedVersionAndResume(client, HITLS_VERSION_TLS12, true), HITLS_SUCCESS);

EXIT:
    g_lowVersionResumeSession = NULL;
    HITLS_CFG_FreeConfig(tls12ClientConfig);
    HITLS_CFG_FreeConfig(tls12ServerConfig);
    HITLS_CFG_FreeConfig(resumeClientConfig);
    HITLS_CFG_FreeConfig(resumeServerConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(session);
}
/* END_CASE */

/** @
* @test     UT_SESSION_CACHE_MODE_BASIC_TC001
* @title    Test basic session cache mode setting and getting.
*
* @brief    1. Create TLS config and set different basic cache modes
*           2. Get and verify the cache mode values
*           3. Test bit flag checks
* @expect   1. All basic modes set successfully
*           2. Retrieved mode values match set values
*           3. Bit flag checks work correctly
@ */
/* BEGIN_CASE */
void UT_SESSION_CACHE_MODE_BASIC_TC001()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    // Test HITLS_SESS_CACHE_NO
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_NO), HITLS_SUCCESS);
    uint32_t mode = 0;
    ASSERT_EQ(HITLS_CFG_GetSessionCacheMode(config, &mode), HITLS_SUCCESS);
    ASSERT_EQ(mode, HITLS_SESS_CACHE_NO);

    // Test HITLS_SESS_CACHE_CLIENT
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_CLIENT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_GetSessionCacheMode(config, &mode), HITLS_SUCCESS);
    ASSERT_EQ(mode, HITLS_SESS_CACHE_CLIENT);
    ASSERT_TRUE((mode & HITLS_SESS_CACHE_CLIENT) != 0);

    // Test HITLS_SESS_CACHE_SERVER
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_SERVER), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_GetSessionCacheMode(config, &mode), HITLS_SUCCESS);
    ASSERT_EQ(mode, HITLS_SESS_CACHE_SERVER);
    ASSERT_TRUE((mode & HITLS_SESS_CACHE_SERVER) != 0);

    // Test HITLS_SESS_CACHE_BOTH
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_BOTH), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_GetSessionCacheMode(config, &mode), HITLS_SUCCESS);
    ASSERT_EQ(mode, HITLS_SESS_CACHE_BOTH);
    ASSERT_TRUE((mode & HITLS_SESS_CACHE_CLIENT) != 0);
    ASSERT_TRUE((mode & HITLS_SESS_CACHE_SERVER) != 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test     UT_SESSION_CACHE_MODE_NO_CACHE_TC002
* @title    Test HITLS_SESS_CACHE_NO mode behavior.
*
* @brief    1. Set cache mode to NO on both client and server
*           2. Establish TLS connection
*           3. Try session resumption
* @expect   1. Connection succeeds
*           2. Session not cached, resumption fails
@ */
/* BEGIN_CASE */
void UT_SESSION_CACHE_MODE_NO_CACHE_TC002()
{
    FRAME_Init();
    HITLS_Config *clientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);

    // Set NO cache mode for both
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(clientConfig, HITLS_SESS_CACHE_NO), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(serverConfig, HITLS_SESS_CACHE_NO), HITLS_SUCCESS);
    HITLS_CFG_SetSessionTicketSupport(serverConfig, false);
    FRAME_LinkObj *client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    // First connection
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    HITLS_Session *clientSession = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(clientSession != NULL);

    FRAME_FreeLink(client);
    FRAME_FreeLink(server);

    // Second connection with session
    client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(HITLS_SetSession(client->ssl, clientSession), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    // Verify session not reused due to NO cache mode
    bool isReused = false;
    ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &isReused), HITLS_SUCCESS);
    ASSERT_EQ(isReused, false);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(clientSession);
}
/* END_CASE */

/** @
* @test     UT_SESSION_CACHE_MODE_BOTH_TC003
* @title    Test HITLS_SESS_CACHE_BOTH mode behavior.
*
* @brief    1. Set cache mode to BOTH on both client and server
*           2. Establish TLS connection and get session
*           3. Try session resumption
* @expect   1. Connection succeeds
*           2. Session resumption succeeds
@ */
/* BEGIN_CASE */
void UT_SESSION_CACHE_MODE_BOTH_TC003()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    // Set BOTH cache mode
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_BOTH), HITLS_SUCCESS);

    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    // First connection
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    HITLS_Session *clientSession = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(clientSession != NULL);

    FRAME_FreeLink(client);
    FRAME_FreeLink(server);

    // Second connection with session resumption
    client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(HITLS_SetSession(client->ssl, clientSession), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    // Verify session reused
    bool isReused = false;
    ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &isReused), HITLS_SUCCESS);
    ASSERT_EQ(isReused, true);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(clientSession);
}
/* END_CASE */

#ifdef HITLS_TLS_FEATURE_SESSION
/** @
* @test     UT_SESSION_CACHE_MODE_DISABLE_INTERNAL_STORE_TC004
* @title    Test HITLS_SESS_DISABLE_INTERNAL_STORE mode.
*
* @brief    1. Set cache mode with DISABLE_INTERNAL_STORE flag
*           2. Establish TLS connection
*           3. Check that sessions are not stored internally
* @expect   1. Connection succeeds
*           2. Sessions not stored in internal cache
@ */
/* BEGIN_CASE */
void UT_SESSION_CACHE_MODE_DISABLE_INTERNAL_STORE_TC004()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    // Set SERVER cache mode with DISABLE_INTERNAL_STORE
    uint32_t mode = HITLS_SESS_CACHE_SERVER | HITLS_SESS_DISABLE_INTERNAL_STORE;
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, mode), HITLS_SUCCESS);

    // Verify mode was set correctly
    uint32_t getMode = 0;
    ASSERT_EQ(HITLS_CFG_GetSessionCacheMode(config, &getMode), HITLS_SUCCESS);
    ASSERT_TRUE((getMode & HITLS_SESS_CACHE_SERVER) != 0);
    ASSERT_TRUE((getMode & HITLS_SESS_DISABLE_INTERNAL_STORE) != 0);

    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    // Establish connection
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    HITLS_Session *clientSession = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(clientSession != NULL);

    // Check cache size - should be 0 due to DISABLE_INTERNAL_STORE
    ASSERT_EQ(BSL_HASH_Size(client->ssl->globalConfig->sessMgr->hash), 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(clientSession);
}
/* END_CASE */

/** @
* @test     UT_SESSION_CACHE_MODE_ENABLE_TIME_UPDATE_TC005
* @title    Test HITLS_SESS_ENABLE_TIME_UPDATE mode.
*
* @brief    1. Set cache mode with ENABLE_TIME_UPDATE flag
*           2. Establish TLS connection and get session
*           3. Resume session and check time update
* @expect   1. Connection succeeds
*           2. Session time gets updated on resumption
@ */
/* BEGIN_CASE */
void UT_SESSION_CACHE_MODE_ENABLE_TIME_UPDATE_TC005()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    // Set SERVER cache mode with ENABLE_TIME_UPDATE
    uint32_t mode = HITLS_SESS_CACHE_SERVER | HITLS_SESS_ENABLE_TIME_UPDATE;
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, mode), HITLS_SUCCESS);

    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    // First connection
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    HITLS_Session *clientSession = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(clientSession != NULL);

    // Get initial timeout
    uint64_t initialTimeout = HITLS_SESS_GetTimeout(clientSession);
    ASSERT_TRUE(initialTimeout > 0);

    FRAME_FreeLink(client);
    FRAME_FreeLink(server);

    // Sleep briefly to ensure time difference
    sleep(1);

    // Second connection with session resumption
    client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(HITLS_SetSession(client->ssl, clientSession), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    // Verify session reused
    bool isReused = false;
    ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &isReused), HITLS_SUCCESS);
    ASSERT_EQ(isReused, true);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(clientSession);
}
/* END_CASE */

/** @
* @test     UT_SESSION_CACHE_MODE_COMBINED_FLAGS_TC006
* @title    Test combined cache mode flags.
*
* @brief    1. Set cache mode with multiple flags combined
*           2. Verify all flags are set correctly
*           3. Test basic functionality with combined flags
* @expect   1. All flags set correctly
*           2. Combined behavior works as expected
@ */
/* BEGIN_CASE */
void UT_SESSION_CACHE_MODE_COMBINED_FLAGS_TC006()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    // Set combined flags: SERVER + ENABLE_TIME_UPDATE + DISABLE_AUTO_CLEANUP
    uint32_t mode = HITLS_SESS_CACHE_SERVER | HITLS_SESS_ENABLE_TIME_UPDATE |
                    HITLS_SESS_DISABLE_AUTO_CLEANUP;
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, mode), HITLS_SUCCESS);

    // Verify all flags are set
    uint32_t getMode = 0;
    ASSERT_EQ(HITLS_CFG_GetSessionCacheMode(config, &getMode), HITLS_SUCCESS);
    ASSERT_TRUE((getMode & HITLS_SESS_CACHE_SERVER) != 0);
    ASSERT_TRUE((getMode & HITLS_SESS_ENABLE_TIME_UPDATE) != 0);
    ASSERT_TRUE((getMode & HITLS_SESS_DISABLE_AUTO_CLEANUP) != 0);

    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    // Test basic connection with combined flags
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    HITLS_Session *clientSession = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(clientSession != NULL);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(clientSession);
}
/* END_CASE */
#endif /* HITLS_TLS_FEATURE_SESSION */

/** @
* @test     UT_SESSION_CACHE_MODE_NULL_INPUT_TC007
* @title    Test session cache mode with NULL inputs.
*
* @brief    1. Test HITLS_CFG_SetSessionCacheMode with NULL config
*           2. Test HITLS_CFG_GetSessionCacheMode with NULL config
*           3. Test HITLS_CFG_GetSessionCacheMode with NULL mode pointer
* @expect   1. All NULL input tests return HITLS_NULL_INPUT
@ */
/* BEGIN_CASE */
void UT_SESSION_CACHE_MODE_NULL_INPUT_TC007()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    uint32_t mode = 0;

    // Test SetSessionCacheMode with NULL config
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(NULL, HITLS_SESS_CACHE_SERVER), HITLS_NULL_INPUT);

    // Test GetSessionCacheMode with NULL config
    ASSERT_EQ(HITLS_CFG_GetSessionCacheMode(NULL, &mode), HITLS_NULL_INPUT);

    // Test GetSessionCacheMode with NULL mode pointer
    ASSERT_EQ(HITLS_CFG_GetSessionCacheMode(config, NULL), HITLS_NULL_INPUT);

EXIT:
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test     UT_SESSION_CACHE_MODE_BACKWARD_COMPATIBILITY_TC008
* @title    Test backward compatibility with old enum values.
*
* @brief    1. Use old enum values to set cache modes
*           2. Verify functionality remains unchanged
*           3. Test session resumption with old values
* @expect   1. Old enum values work correctly
*           2. Session resumption works as before
@ */
/* BEGIN_CASE */
void UT_SESSION_CACHE_MODE_BACKWARD_COMPATIBILITY_TC008()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    // Test with old enum values (should still work)
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_BOTH), HITLS_SUCCESS);

    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    // First connection
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    HITLS_Session *clientSession = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(clientSession != NULL);

    FRAME_FreeLink(client);
    FRAME_FreeLink(server);

    // Second connection with session resumption
    client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(HITLS_SetSession(client->ssl, clientSession), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    // Verify backward compatibility - session should be reused
    bool isReused = false;
    ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &isReused), HITLS_SUCCESS);
    ASSERT_EQ(isReused, true);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(clientSession);
}
/* END_CASE */

#ifdef HITLS_TLS_FEATURE_SESSION_CACHE_CB
/* Global variables for external cache simulation */
#define MAX_EXTERNAL_SESSIONS 10
static HITLS_Session *g_externalSessionCache[MAX_EXTERNAL_SESSIONS];
static uint8_t g_externalSessionIds[MAX_EXTERNAL_SESSIONS][32];
static uint32_t g_externalSessionIdLens[MAX_EXTERNAL_SESSIONS];
static uint32_t g_externalSessionCount = 0;
static bool g_sessionGetCbCalled = false;
static bool g_sessionRemoveCbCalled = false;
static int32_t g_copyParamValue = 1;

/* Helper function to clear external cache */
static void ClearExternalCache(void)
{
    for (uint32_t i = 0; i < g_externalSessionCount; i++) {
        if (g_copyParamValue == 1) {
            HITLS_SESS_Free(g_externalSessionCache[i]);
        }
        g_externalSessionCache[i] = NULL;
    }
    g_externalSessionCount = 0;
    g_sessionGetCbCalled = false;
    g_sessionRemoveCbCalled = false;
    g_copyParamValue = 1;
}

/* External session get callback implementation */
static HITLS_Session *TestSessionGetCb(HITLS_Ctx *ctx, const uint8_t *data, int32_t len, int32_t *copy)
{
    (void)ctx;
    g_sessionGetCbCalled = true;

    for (uint32_t i = 0; i < g_externalSessionCount; i++) {
        if (g_externalSessionIdLens[i] == (uint32_t)len && memcmp(g_externalSessionIds[i], data, len) == 0) {
            *copy = g_copyParamValue;
            return g_externalSessionCache[i];
        }
    }
    return NULL;
}

/* External session remove callback implementation */
static void TestSessionRemoveCb(HITLS_Config *config, HITLS_Session *sess)
{
    (void)config;
    (void)sess;
    g_sessionRemoveCbCalled = true;
}

/* Helper function to store session in external cache */
static void StoreSessionInExternalCache(HITLS_Session *sess)
{
    if (g_externalSessionCount >= MAX_EXTERNAL_SESSIONS) {
        return;
    }

    uint32_t index = g_externalSessionCount;
    g_externalSessionCache[index] = HITLS_SESS_Dup(sess);
    g_externalSessionIdLens[index] = 32;
    HITLS_SESS_GetSessionId(sess, g_externalSessionIds[index], &g_externalSessionIdLens[index]);
    g_externalSessionCount++;
}

/** @
* @test     UT_EXTERNAL_CACHE_GET_CB_BASIC_TC001
* @title    Test SessionGetCb interface setting.
*
* @brief    1. Create TLS config and set SessionGetCb callback
*           2. Verify callback setting succeeds
*           3. Test NULL input error handling
* @expect   1. Callback sets successfully
*           2. NULL input returns HITLS_NULL_INPUT
@ */
/* BEGIN_CASE */
void UT_EXTERNAL_CACHE_GET_CB_BASIC_TC001()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearExternalCache();

    ASSERT_EQ(HITLS_CFG_SetSessionGetCb(config, TestSessionGetCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionGetCb(NULL, TestSessionGetCb), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_CFG_SetSessionGetCb(config, NULL), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    ClearExternalCache();
}
/* END_CASE */

/** @
* @test     UT_EXTERNAL_CACHE_REMOVE_CB_BASIC_TC002
* @title    Test SessionRemoveCb interface setting.
*
* @brief    1. Create TLS config and set SessionRemoveCb callback
*           2. Verify callback setting succeeds
*           3. Test NULL input error handling
* @expect   1. Callback sets successfully
*           2. NULL input returns HITLS_NULL_INPUT
@ */
/* BEGIN_CASE */
void UT_EXTERNAL_CACHE_REMOVE_CB_BASIC_TC002()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearExternalCache();

    ASSERT_EQ(HITLS_CFG_SetSessionRemoveCb(config, TestSessionRemoveCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionRemoveCb(NULL, TestSessionRemoveCb), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_CFG_SetSessionRemoveCb(config, NULL), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    ClearExternalCache();
}
/* END_CASE */

/** @
* @test     UT_EXTERNAL_CACHE_GET_CB_FUNCTION_TC003
* @title    Test SessionGetCb basic functionality.
*
* @brief    1. Set external lookup mode and callback
*           2. Establish TLS connection and store session externally
*           3. Try session resumption using external cache
* @expect   1. External callback is called
*           2. Session resumption succeeds
@ */
/* BEGIN_CASE */
void UT_EXTERNAL_CACHE_GET_CB_FUNCTION_TC003(int copyParamValue)
{
    FRAME_Init();
    HITLS_Config *clientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);

    ClearExternalCache();
    g_copyParamValue = copyParamValue;

    /* Set external lookup mode on server */
    uint32_t mode = HITLS_SESS_CACHE_SERVER | HITLS_SESS_DISABLE_INTERNAL_LOOKUP;
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(serverConfig, mode), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionGetCb(serverConfig, TestSessionGetCb), HITLS_SUCCESS);
    HITLS_CFG_SetSessionTicketSupport(serverConfig, false);
    /* Set client cache mode */
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(clientConfig, HITLS_SESS_CACHE_CLIENT), HITLS_SUCCESS);

    FRAME_LinkObj *client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    /* First connection */
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    HITLS_Session *clientSession = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(clientSession != NULL);

    /* Store session in external cache manually */
    StoreSessionInExternalCache(clientSession);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);

    /* Reset callback flag */
    g_sessionGetCbCalled = false;

    /* Second connection with session resumption */
    client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(HITLS_SetSession(client->ssl, clientSession), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Verify external callback was called */
    ASSERT_TRUE(g_sessionGetCbCalled);

    /* Verify session reused */
    bool isReused = false;
    ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &isReused), HITLS_SUCCESS);
    ASSERT_TRUE(isReused);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(clientSession);
    ClearExternalCache();
}
/* END_CASE */

/** @
* @test     UT_EXTERNAL_CACHE_REMOVE_CB_FUNCTION_TC004
* @title    Test SessionRemoveCb functionality.
*
* @brief    1. Set SessionRemoveCb callback
*           2. Create session and verify it's stored internally
*           3. Clear timeout sessions to trigger remove callback
* @expect   1. Remove callback is called when session is removed
@ */
/* BEGIN_CASE */
void UT_EXTERNAL_CACHE_REMOVE_CB_FUNCTION_TC004()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearExternalCache();

    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_SERVER), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionRemoveCb(config, TestSessionRemoveCb), HITLS_SUCCESS);
    HITLS_CFG_SetSessionTicketSupport(config, false);

    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    HITLS_Session *clientSession = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(clientSession != NULL);

    /* Verify session was stored in cache */
    ASSERT_TRUE(BSL_HASH_Size(client->ssl->globalConfig->sessMgr->hash) > 0);

    g_sessionRemoveCbCalled = false;

    /* Clear timeout sessions to trigger remove callback */
    uint64_t futureTime = (uint64_t)time(NULL) + 86400; /* 24 hours in future */
    ASSERT_EQ(HITLS_CFG_ClearTimeoutSession(config, futureTime), HITLS_SUCCESS);

    /* Verify remove callback was called */
    ASSERT_TRUE(g_sessionRemoveCbCalled);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(clientSession);
    ClearExternalCache();
}
/* END_CASE */

/** @
* @test     UT_EXTERNAL_CACHE_FULL_EXTERNAL_MODE_TC005
* @title    Test complete external cache mode.
*
* @brief    1. Enable full external mode (disable both internal store and lookup)
*           2. Verify external callbacks work correctly
*           3. Test session resumption through external cache
* @expect   1. External callbacks are used
*           2. Session resumption works through external cache
@ */
/* BEGIN_CASE */
void UT_EXTERNAL_CACHE_FULL_EXTERNAL_MODE_TC005(int copyParamValue)
{
    FRAME_Init();
    HITLS_Config *clientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);

    ClearExternalCache();
    g_copyParamValue = copyParamValue;

    /* Set complete external mode on server */
    uint32_t mode = HITLS_SESS_CACHE_SERVER | HITLS_SESS_DISABLE_INTERNAL_STORE | HITLS_SESS_DISABLE_INTERNAL_LOOKUP;
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(serverConfig, mode), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_CFG_SetSessionGetCb(serverConfig, TestSessionGetCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionRemoveCb(serverConfig, TestSessionRemoveCb), HITLS_SUCCESS);

    /* Set client cache mode */
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(clientConfig, HITLS_SESS_CACHE_CLIENT), HITLS_SUCCESS);
    HITLS_CFG_SetSessionTicketSupport(serverConfig, false);

    FRAME_LinkObj *client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    /* First connection */
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    HITLS_Session *clientSession = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(clientSession != NULL);

    /* Manually store in external cache (simulating application behavior) */
    StoreSessionInExternalCache(clientSession);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);

    /* Reset flags */
    g_sessionGetCbCalled = false;

    /* Second connection using external cache */
    client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(HITLS_SetSession(client->ssl, clientSession), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Verify external callback was used */
    ASSERT_TRUE(g_sessionGetCbCalled);

    /* Verify session resumption succeeded */
    bool isReused = false;
    ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &isReused), HITLS_SUCCESS);
    ASSERT_TRUE(isReused);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(clientSession);
    ClearExternalCache();
}
/* END_CASE */
#endif /* HITLS_TLS_FEATURE_SESSION_CACHE_CB */

#ifdef HITLS_TLS_FEATURE_SESSION_CUSTOM_TICKET
/* Global variables for custom session ticket extension testing */
static bool g_sessionTicketExtProcessCbCalled = false;
static uint8_t *g_receivedExtData = NULL;
static uint32_t g_receivedExtDataLen = 0;
static void *g_receivedExtArg = NULL;
static int32_t g_extProcessReturnValue = 1;
static const char *TEST_USER_ARG = "TestUserArg";

/* Helper function to clear session ticket extension test state */
static void ClearSessionTicketExtState(void)
{
    g_sessionTicketExtProcessCbCalled = false;
    if (g_receivedExtData != NULL) {
        BSL_SAL_FREE(g_receivedExtData);
        g_receivedExtData = NULL;
    }
    g_receivedExtDataLen = 0;
    g_receivedExtArg = NULL;
    g_extProcessReturnValue = HITLS_SUCCESS;
}

/* Session ticket extension process callback implementation */
static int32_t TestSessionTicketExtProcessCb(HITLS_Ctx *ctx, const uint8_t *data, int32_t len, void *arg)
{
    (void)ctx;
    g_sessionTicketExtProcessCbCalled = true;

    /* Store received data for verification */
    if (data != NULL && len > 0) {
        g_receivedExtData = BSL_SAL_Malloc(len);
        if (g_receivedExtData != NULL) {
            memcpy(g_receivedExtData, data, len);
            g_receivedExtDataLen = (uint32_t)len;
        }
    }

    g_receivedExtArg = arg;
    return g_extProcessReturnValue;
}
/** @
* @test     UT_CUSTOM_SESSION_TICKET_EXT_DATA_BASIC_TC001
* @title    Test basic extension data setting functionality.
*
* @brief    1. Create TLS config and set custom extension data
*           2. Verify data is correctly stored
*           3. Test data replacement
* @expect   1. Extension data sets successfully
*           2. Data is correctly copied and stored
*           3. Data replacement works correctly
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_EXT_DATA_BASIC_TC001()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    HITLS_Ctx *ctx = HITLS_New(config);
    ASSERT_TRUE(ctx != NULL);
    ClearSessionTicketExtState();

    /* Test setting small extension data */
    uint8_t testData1[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                           0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10};
    ASSERT_EQ(HITLS_SetSessionTicketExtData(ctx, testData1, sizeof(testData1)), HITLS_SUCCESS);

    /* Test data replacement */
    uint8_t testData2[32];
    for (int i = 0; i < 32; i++) {
        testData2[i] = (uint8_t)(i + 0x20);
    }
    ASSERT_EQ(HITLS_SetSessionTicketExtData(ctx, testData2, sizeof(testData2)), HITLS_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    HITLS_Free(ctx);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_EXT_DATA_REPLACE_TC002
* @title    Test extension data replacement functionality.
*
* @brief    1. Create TLS config and set initial extension data
*           2. Replace with different data
*           3. Verify old data is properly released
* @expect   1. Both data settings succeed
*           2. Data is properly replaced
*           3. No memory leaks occur
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_EXT_DATA_REPLACE_TC002()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    HITLS_Ctx *ctx = HITLS_New(config);
    ASSERT_TRUE(ctx != NULL);
    ClearSessionTicketExtState();

    /* First data setting */
    uint8_t testData1[32];
    memset(testData1, 0xAA, sizeof(testData1));
    ASSERT_EQ(HITLS_SetSessionTicketExtData(ctx, testData1, sizeof(testData1)), HITLS_SUCCESS);

    /* Second data setting (replacement) */
    uint8_t testData2[64];
    memset(testData2, 0xBB, sizeof(testData2));
    ASSERT_EQ(HITLS_SetSessionTicketExtData(ctx, testData2, sizeof(testData2)), HITLS_SUCCESS);

    /* Third setting with smaller data */
    uint8_t testData3[16];
    memset(testData3, 0xCC, sizeof(testData3));
    ASSERT_EQ(HITLS_SetSessionTicketExtData(ctx, testData3, sizeof(testData3)), HITLS_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    HITLS_Free(ctx);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_EXT_PROCESS_CB_BASIC_TC003
* @title    Test extension process callback setting.
*
* @brief    1. Create TLS config and set extension process callback
*           2. Verify callback and argument are correctly stored
*           3. Test callback replacement
* @expect   1. Callback sets successfully
*           2. Parameters are correctly stored
*           3. Callback replacement works
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_EXT_PROCESS_CB_BASIC_TC003()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    HITLS_Ctx *ctx = HITLS_New(config);
    ASSERT_TRUE(ctx != NULL);
    ClearSessionTicketExtState();

    /* Set callback with user argument */
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(ctx, TestSessionTicketExtProcessCb, (void *)TEST_USER_ARG),
              HITLS_SUCCESS);

    /* Replace callback with different argument */
    const char *newArg = "NewUserArg";
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(ctx, TestSessionTicketExtProcessCb, (void *)newArg), HITLS_SUCCESS);

    /* Set callback to NULL (valid operation) */
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(ctx, NULL, NULL), HITLS_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    HITLS_Free(ctx);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_EXT_DATA_PARAM_TC004
* @title    Test extension data parameter validation.
*
* @brief    1. Test NULL config parameter
*           2. Test NULL data with non-zero size
*           3. Test non-NULL data with zero size
*           4. Test large data size
* @expect   1. NULL config returns HITLS_NULL_INPUT
*           2. Invalid parameter combinations return appropriate error codes
*           3. Valid parameters return HITLS_SUCCESS
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_EXT_DATA_PARAM_TC004()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    HITLS_Ctx *ctx = HITLS_New(config);
    ASSERT_TRUE(ctx != NULL);
    ClearSessionTicketExtState();

    uint8_t testData[16] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                            0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10};

    /* Test NULL config */
    ASSERT_EQ(HITLS_SetSessionTicketExtData(NULL, testData, sizeof(testData)), HITLS_INVALID_INPUT);

    /* Test NULL data with non-zero size */
    ASSERT_EQ(HITLS_SetSessionTicketExtData(ctx, NULL, 16), HITLS_INVALID_INPUT);

    /* Test non-NULL data with zero size */
    ASSERT_EQ(HITLS_SetSessionTicketExtData(ctx, testData, 0), HITLS_INVALID_INPUT);

    /* Test valid parameters */
    ASSERT_EQ(HITLS_SetSessionTicketExtData(ctx, testData, sizeof(testData)), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    HITLS_Free(ctx);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_EXT_PROCESS_CB_PARAM_TC005
* @title    Test extension process callback parameter validation.
*
* @brief    1. Test NULL config parameter
*           2. Test NULL callback with non-NULL arg
*           3. Test non-NULL callback with NULL arg
*           4. Test valid parameter combinations
* @expect   1. NULL config returns HITLS_NULL_INPUT
*           2. Other combinations should work as designed
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_EXT_PROCESS_CB_PARAM_TC005()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    HITLS_Ctx *ctx = HITLS_New(config);
    ASSERT_TRUE(ctx != NULL);
    ClearSessionTicketExtState();

    /* Test NULL config */
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(NULL, TestSessionTicketExtProcessCb, (void *)TEST_USER_ARG),
              HITLS_NULL_INPUT);

    /* Test NULL callback with non-NULL arg (should succeed) */
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(ctx, NULL, (void *)TEST_USER_ARG), HITLS_SUCCESS);

    /* Test non-NULL callback with NULL arg (should succeed) */
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(ctx, TestSessionTicketExtProcessCb, NULL), HITLS_SUCCESS);

    /* Test valid combination */
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(ctx, TestSessionTicketExtProcessCb, (void *)TEST_USER_ARG),
              HITLS_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    HITLS_Free(ctx);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_CLIENT_SEND_EXT_TC006
* @title    Test client sending custom extension data in handshake.
*
* @brief    1. Set extension data on client config
*           2. Set process callback on server config
*           3. Establish TLS connection
*           4. Verify server receives extension data correctly
* @expect   1. TLS handshake succeeds
*           2. Server callback is called
*           3. Received data matches sent data
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_CLIENT_SEND_EXT_TC006()
{
    FRAME_Init();
    HITLS_Config *clientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);

    ClearSessionTicketExtState();

    FRAME_LinkObj *client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    uint8_t clientExtData[] = "ClientExtensionData123";
    ASSERT_EQ(HITLS_SetSessionTicketExtData(client->ssl, clientExtData, sizeof(clientExtData)), HITLS_SUCCESS);
    g_extProcessReturnValue = 1;
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(server->ssl, TestSessionTicketExtProcessCb, (void *)TEST_USER_ARG),
              HITLS_SUCCESS);
    /* Establish connection */
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Verify server callback was called */
    ASSERT_TRUE(g_sessionTicketExtProcessCbCalled);

    /* Verify received data matches sent data */
    ASSERT_TRUE(g_receivedExtData != NULL);
    ASSERT_EQ(g_receivedExtDataLen, sizeof(clientExtData));
    ASSERT_EQ(memcmp(g_receivedExtData, clientExtData, g_receivedExtDataLen), 0);

    /* Verify user argument was passed correctly */
    ASSERT_EQ(g_receivedExtArg, (void *)TEST_USER_ARG);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_BIDIRECTIONAL_EXT_TC008
* @title    Test bidirectional custom extension data exchange.
*
* @brief    1. Set different extension data on both client and server
*           2. Set process callbacks on both sides
*           3. Establish TLS connection
*           4. Verify both sides receive correct extension data
* @expect   1. TLS handshake succeeds
*           2. Both callbacks are called
*           3. Each side receives correct data from the other
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_BIDIRECTIONAL_EXT_TC008()
{
    FRAME_Init();
    HITLS_Config *clientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);

    ClearSessionTicketExtState();

    FRAME_LinkObj *client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    /* Set extension data on both sides */
    uint8_t clientExtData[] = "ClientBidirectionalData";
    uint8_t serverExtData[] = "ServerBidirectionalData";

    ASSERT_EQ(HITLS_SetSessionTicketExtData(client->ssl, clientExtData, sizeof(clientExtData)), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetSessionTicketExtData(server->ssl, serverExtData, sizeof(serverExtData)), HITLS_SUCCESS);
    g_extProcessReturnValue = 1;
    /* Note: In bidirectional scenario, we need to track which callback was called
     * This is a simplified test - real implementation might need more sophisticated tracking */
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(client->ssl, TestSessionTicketExtProcessCb, (void *)"ClientReceiver"),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(server->ssl, TestSessionTicketExtProcessCb, (void *)"ServerReceiver"),
              HITLS_SUCCESS);
    /* Establish connection */
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    /* At least one callback should be called in bidirectional scenario */
    ASSERT_TRUE(g_sessionTicketExtProcessCbCalled);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_CALLBACK_FUNCTION_TC009
* @title    Test extension process callback complete functionality.
*
* @brief    1. Set extension data and callback
*           2. Verify callback parameters are correct
*           3. Test callback with success return
*           4. Verify handshake completes successfully
* @expect   1. Callback is called with correct parameters
*           2. User argument is passed correctly
*           3. TLS handshake succeeds
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_CALLBACK_FUNCTION_TC009()
{
    FRAME_Init();
    HITLS_Config *clientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);

    ClearSessionTicketExtState();

    FRAME_LinkObj *client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    /* Set up test scenario */
    uint8_t testExtData[] = {0x48, 0x49, 0x54, 0x4C, 0x53, 0x2D, 0x54, 0x65, 0x73, 0x74,
                             0x2D, 0x45, 0x78, 0x74, 0x2D, 0x44, 0x61, 0x74, 0x61}; /* "HITLS-Test-Ext-Data" */

    ASSERT_EQ(HITLS_SetSessionTicketExtData(client->ssl, testExtData, sizeof(testExtData)), HITLS_SUCCESS);

    /* Set callback that returns success */
    g_extProcessReturnValue = 1;
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(server->ssl, TestSessionTicketExtProcessCb, (void *)TEST_USER_ARG),
              HITLS_SUCCESS);

    /* Establish connection */
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Verify callback was called */
    ASSERT_TRUE(g_sessionTicketExtProcessCbCalled);

    /* Verify callback parameters */
    ASSERT_TRUE(g_receivedExtData != NULL);
    ASSERT_EQ(g_receivedExtDataLen, sizeof(testExtData));
    ASSERT_EQ(memcmp(g_receivedExtData, testExtData, sizeof(testExtData)), 0);
    ASSERT_EQ(g_receivedExtArg, (void *)TEST_USER_ARG);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_CALLBACK_ERROR_TC010
* @title    Test extension process callback error handling.
*
* @brief    1. Set extension data and callback that returns error
*           2. Attempt TLS handshake
*           3. Verify handshake fails when callback returns error
* @expect   1. Callback is called
*           2. Handshake fails when callback returns error
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_CALLBACK_ERROR_TC010()
{
    FRAME_Init();
    HITLS_Config *clientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);

    ClearSessionTicketExtState();

    FRAME_LinkObj *client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    /* Set extension data */
    uint8_t testExtData[] = "TestErrorHandling";
    ASSERT_EQ(HITLS_SetSessionTicketExtData(client->ssl, testExtData, sizeof(testExtData)), HITLS_SUCCESS);

    /* Set callback that returns error */
    g_extProcessReturnValue = 0;
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(server->ssl, TestSessionTicketExtProcessCb, (void *)TEST_USER_ARG),
              HITLS_SUCCESS);

    /* Attempt connection - should fail due to callback error */
    ASSERT_TRUE(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT) != HITLS_SUCCESS);

    /* Verify callback was called */
    ASSERT_TRUE(g_sessionTicketExtProcessCbCalled);

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_NO_CALLBACK_TC011
* @title    Test default behavior when no callback is set.
*
* @brief    1. Set extension data but no process callback
*           2. Establish TLS connection
*           3. Verify handshake succeeds (extension data is ignored)
* @expect   1. TLS handshake succeeds
*           2. Extension data is sent but ignored by receiver
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_NO_CALLBACK_TC011()
{
    FRAME_Init();
    HITLS_Config *clientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);

    ClearSessionTicketExtState();

    FRAME_LinkObj *client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    /* Do NOT set callback on server - test default behavior */
    /* Set extension data on client, but no callback on server */
    uint8_t testExtData[] = "NoCallbackTestData";
    ASSERT_EQ(HITLS_SetSessionTicketExtData(client->ssl, testExtData, sizeof(testExtData) - 1), HITLS_SUCCESS);

    /* Establish connection - should succeed */
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Verify callback was NOT called (no callback set) */
    ASSERT_TRUE(!g_sessionTicketExtProcessCbCalled);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_TLS12_COMPAT_TC012
* @title    Test TLS 1.2 compatibility with custom extensions.
*
* @brief    1. Create TLS 1.2 configs with extension data
*           2. Establish TLS 1.2 connection
*           3. Verify extension functionality works
* @expect   1. TLS 1.2 handshake succeeds
*           2. Extension data is properly exchanged
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_TLS12_COMPAT_TC012()
{
    FRAME_Init();
    HITLS_Config *clientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);

    ClearSessionTicketExtState();

    /* Force TLS 1.2 only */
    uint16_t version = HITLS_VERSION_TLS12;
    ASSERT_EQ(HITLS_CFG_SetVersion(clientConfig, version, version), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVersion(serverConfig, version, version), HITLS_SUCCESS);

    FRAME_LinkObj *client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    /* Set extension data */
    uint8_t tls12ExtData[] = "TLS12ExtensionTest";
    ASSERT_EQ(HITLS_SetSessionTicketExtData(client->ssl, tls12ExtData, sizeof(tls12ExtData)), HITLS_SUCCESS);
    g_extProcessReturnValue = 1;
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(server->ssl, TestSessionTicketExtProcessCb, (void *)TEST_USER_ARG),
              HITLS_SUCCESS);

    /* Establish TLS 1.2 connection */
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Verify protocol version is TLS 1.2 */
    uint16_t negotiatedVersion = 0;
    ASSERT_EQ(HITLS_GetNegotiatedVersion(client->ssl, &negotiatedVersion), HITLS_SUCCESS);
    ASSERT_EQ(negotiatedVersion, HITLS_VERSION_TLS12);

    /* Verify extension functionality */
    ASSERT_TRUE(g_sessionTicketExtProcessCbCalled);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_TLS13_COMPAT_TC013
* @title    Test TLS 1.3 compatibility with custom extensions.
*
* @brief    1. Create TLS 1.3 configs with extension data
*           2. Establish TLS 1.3 connection
*           3. Verify extension functionality works
* @expect   1. TLS 1.3 handshake succeeds
*           2. Extension data is properly exchanged
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_TLS13_COMPAT_TC013()
{
    FRAME_Init();
    HITLS_Config *clientConfig = HITLS_CFG_NewTLS13Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);

    ClearSessionTicketExtState();

    /* Force TLS 1.3 only */
    uint16_t version = HITLS_VERSION_TLS13;
    ASSERT_EQ(HITLS_CFG_SetVersion(clientConfig, version, version), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVersion(serverConfig, version, version), HITLS_SUCCESS);

    FRAME_LinkObj *client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    /* Set extension data */
    uint8_t tls13ExtData[] = "TLS13ExtensionTest";
    ASSERT_EQ(HITLS_SetSessionTicketExtData(client->ssl, tls13ExtData, sizeof(tls13ExtData)), HITLS_SUCCESS);
    g_extProcessReturnValue = 1;
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(server->ssl, TestSessionTicketExtProcessCb, (void *)TEST_USER_ARG),
              HITLS_SUCCESS);

    /* Establish TLS 1.3 connection */
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Verify protocol version is TLS 1.3 */
    uint16_t negotiatedVersion = 0;
    ASSERT_EQ(HITLS_GetNegotiatedVersion(client->ssl, &negotiatedVersion), HITLS_SUCCESS);
    ASSERT_EQ(negotiatedVersion, HITLS_VERSION_TLS13);

    /* Verify extension functionality */
    ASSERT_TRUE(g_sessionTicketExtProcessCbCalled);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_LARGE_DATA_TC014
* @title    Test large extension data handling.
*
* @brief    1. Set large extension data (4KB)
*           2. Establish TLS connection
*           3. Verify large data is transmitted correctly
* @expect   1. Large data setting succeeds
*           2. TLS handshake completes
*           3. Large data is received correctly
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_LARGE_DATA_TC014()
{
    FRAME_Init();
    HITLS_Config *clientConfig = HITLS_CFG_NewTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);

    ClearSessionTicketExtState();

    /* Create large extension data (4KB) */
    const size_t largeDataSize = 4096;
    uint8_t *largeExtData = BSL_SAL_Malloc(largeDataSize);
    ASSERT_TRUE(largeExtData != NULL);

    /* Fill with pattern data */
    for (size_t i = 0; i < largeDataSize; i++) {
        largeExtData[i] = (uint8_t)(i & 0xFF);
    }

    FRAME_LinkObj *client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(HITLS_SetSessionTicketExtData(client->ssl, largeExtData, (uint32_t)largeDataSize), HITLS_SUCCESS);
    g_extProcessReturnValue = 1;
    ASSERT_EQ(HITLS_SetSessionTicketExtProcessCb(server->ssl, TestSessionTicketExtProcessCb, (void *)TEST_USER_ARG),
              HITLS_SUCCESS);

    /* Establish connection */
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Verify callback was called */
    ASSERT_TRUE(g_sessionTicketExtProcessCbCalled);

    /* Verify large data was received correctly */
    ASSERT_TRUE(g_receivedExtData != NULL);
    ASSERT_EQ(g_receivedExtDataLen, largeDataSize);
    ASSERT_EQ(memcmp(g_receivedExtData, largeExtData, largeDataSize), 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_SAL_FREE(largeExtData);
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    ClearSessionTicketExtState();
}
/* END_CASE */

/** @
* @test     UT_CUSTOM_SESSION_TICKET_MEMORY_MGMT_TC016
* @title    Test extension data memory management.
*
* @brief    1. Set extension data multiple times
*           2. Verify old data is properly freed
*           3. Free config and verify cleanup
* @expect   1. All data updates succeed
*           2. No memory leaks occur
*           3. Config cleanup is successful
@ */
/* BEGIN_CASE */
void UT_CUSTOM_SESSION_TICKET_MEMORY_MGMT_TC016()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    HITLS_Ctx *ctx = HITLS_New(config);
    ASSERT_TRUE(ctx != NULL);
    ClearSessionTicketExtState();

    /* Set initial data */
    uint8_t data1[] = "InitialMemTestData";
    ASSERT_EQ(HITLS_SetSessionTicketExtData(ctx, data1, sizeof(data1)), HITLS_SUCCESS);

    /* Update with larger data */
    uint8_t data2[256];
    memset(data2, 0xAA, sizeof(data2));
    ASSERT_EQ(HITLS_SetSessionTicketExtData(ctx, data2, sizeof(data2)), HITLS_SUCCESS);

    /* Update with smaller data */
    uint8_t data3[] = "Small";
    ASSERT_EQ(HITLS_SetSessionTicketExtData(ctx, data3, sizeof(data3)), HITLS_SUCCESS);

    /* Set data again after previous settings */
    uint8_t data4[] = "FinalMemTestData";
    ASSERT_EQ(HITLS_SetSessionTicketExtData(ctx, data4, sizeof(data4)), HITLS_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    HITLS_Free(ctx);
    ClearSessionTicketExtState();
}
/* END_CASE */
#endif /* HITLS_TLS_FEATURE_SESSION_CUSTOM_TICKET */

/* Session Management Interface Test Cases */
/* Global variables for session management testing */
static bool g_sessionMgmtRemoveCbCalled = false;
static HITLS_Session *g_sessionMgmtLastRemovedSession = NULL;
static bool g_sessionMgmtRemoveCbCanQueryCache = false;
static bool g_sessionMgmtRemoveCbHasValidSession = false;

/* Helper function to clear session management test state */
static void ClearSessionMgmtState(void)
{
    g_sessionMgmtRemoveCbCalled = false;
    g_sessionMgmtLastRemovedSession = NULL;
    g_sessionMgmtRemoveCbCanQueryCache = false;
    g_sessionMgmtRemoveCbHasValidSession = false;
}

/* Session remove callback for management testing */
static void TestSessionMgmtRemoveCb(HITLS_Config *config, HITLS_Session *sess)
{
    uint32_t cacheSize = 0;
    uint8_t sessionId[HITLS_SESSION_ID_MAX_SIZE] = {0};
    uint32_t sessionIdSize = sizeof(sessionId);

    g_sessionMgmtRemoveCbCalled = true;
    g_sessionMgmtLastRemovedSession = sess;
    g_sessionMgmtRemoveCbCanQueryCache = (BSL_SAL_ThreadReadLock(config->sessMgr->lock) == BSL_SUCCESS);
    if (g_sessionMgmtRemoveCbCanQueryCache) {
        BSL_SAL_ThreadUnlock(config->sessMgr->lock);
        g_sessionMgmtRemoveCbCanQueryCache = (HITLS_CFG_GetSessionCacheSize(config, &cacheSize) == HITLS_SUCCESS);
    }
    g_sessionMgmtRemoveCbHasValidSession =
        (sess != NULL && HITLS_SESS_GetSessionId(sess, sessionId, &sessionIdSize) == HITLS_SUCCESS &&
         sessionIdSize > 0);
}

#if defined(HITLS_TLS_FEATURE_SESSION_CACHE_CB) && defined(HITLS_TLS_FEATURE_SESSION_ID)
static uint32_t g_removeCbCount;
static uint32_t g_removeExpectedSize;
static bool g_removeCbCacheSizeOk;
static BSL_SAL_ThreadLockHandle g_removeFailedLock;
static int32_t g_removeListDataSize;

STUB_DEFINE_RET1(int32_t, BSL_SAL_ThreadWriteLock, BSL_SAL_ThreadLockHandle);
STUB_DEFINE_RET1(BslList *, BSL_LIST_New, int32_t);

static BslList *SessionMgmtListNew(int32_t dataSize)
{
    g_removeListDataSize = dataSize;
    return get_real_BSL_LIST_New()(dataSize);
}

static int32_t SessionMgmtWriteLockFail(BSL_SAL_ThreadLockHandle lock)
{
    if (lock == g_removeFailedLock) {
        return BSL_SAL_ERR_UNKNOWN;
    }
    return get_real_BSL_SAL_ThreadWriteLock()(lock);
}

static void TestSessionMgmtRemoveAfterLoopCb(HITLS_Config *config, HITLS_Session *sess)
{
    (void)sess;
    g_removeCbCount++;
    g_removeCbCacheSizeOk &= (BSL_HASH_Size(config->sessMgr->hash) == g_removeExpectedSize);
}

static HITLS_Session *SessionMgmtNewSession(uint8_t id, bool expired)
{
    HITLS_Session *sess = HITLS_SESS_New();
    if (sess == NULL) {
        return NULL;
    }
    if (HITLS_SESS_SetSessionId(sess, &id, sizeof(id)) != HITLS_SUCCESS ||
        SESS_SetStartTime(sess, expired ? 1 : 10) != HITLS_SUCCESS ||
        HITLS_SESS_SetTimeout(sess, expired ? 1 : 3600) != HITLS_SUCCESS) {
        HITLS_SESS_Free(sess);
        return NULL;
    }
    return sess;
}
#endif

/** @
 * @test UT_SESSION_MGMT_REMOVE_CALLBACK_REENTRY_TC020
 * @precon nan
 * @brief Clear a cache with two expired sessions and one valid session; check its size in every removal callback.
 * @expect Timeout clearing calls back twice with hash size 1; full clearing calls back three times with hash size 0.
 @ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_REMOVE_CALLBACK_REENTRY_TC020(int clearTime)
{
#if defined(HITLS_TLS_FEATURE_SESSION_CACHE_CB) && defined(HITLS_TLS_FEATURE_SESSION_ID)
    HITLS_Config *config = NULL;
    HITLS_Session *sessions[3] = {0};

    FRAME_Init();
    g_removeCbCount = 0;
    g_removeExpectedSize = clearTime == 0 ? 0 : 1;
    g_removeCbCacheSizeOk = true;
    config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(HITLS_CFG_SetSessionRemoveCb(config, TestSessionMgmtRemoveAfterLoopCb), HITLS_SUCCESS);
    for (uint8_t i = 0; i < 3; i++) {
        sessions[i] = SessionMgmtNewSession(i + 1, i < 2);
        ASSERT_TRUE(sessions[i] != NULL);
        SESSMGR_InsertSession(config->sessMgr, sessions[i], true);
    }
    ASSERT_EQ(BSL_HASH_Size(config->sessMgr->hash), 3);
    ASSERT_EQ(HITLS_CFG_ClearTimeoutSession(config, clearTime), HITLS_SUCCESS);
    ASSERT_TRUE(g_removeCbCacheSizeOk);
    ASSERT_EQ(g_removeCbCount, 3 - g_removeExpectedSize);
    ASSERT_EQ(BSL_HASH_Size(config->sessMgr->hash), g_removeExpectedSize);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    for (uint32_t i = 0; i < 3; i++) {
        HITLS_SESS_Free(sessions[i]);
    }
    HITLS_CFG_FreeConfig(config);
#else
    (void)clearTime;
    SKIP_TEST();
#endif
}
/* END_CASE */

/** @
 * @test UT_SESSION_MGMT_REMOVE_LOCK_FAILURE_TC021
 * @precon nan
 * @brief Cache one expired session and make its cache write lock return BSL_SAL_ERR_UNKNOWN.
 *        Exercise removal and clearing with the removal callback disabled and enabled.
 * @expect Return BSL_SAL_ERR_UNKNOWN; cache size 1, resumable session, 2 references, no callback, one error entry.
 *
 * Matrix (local debug run, 2026-10-15; callback: 0 = unset, 1 = TestSessionMgmtRemoveCb):
 * operation | callback | API under test                           | Result
 * 0         | 0        | HITLS_CFG_RemoveSession(config, sess)    | PASS
 * 0         | 1        | HITLS_CFG_RemoveSession(config, sess)    | PASS
 * 1         | 0        | HITLS_CFG_ClearTimeoutSession(config, 10) | PASS
 * 1         | 1        | HITLS_CFG_ClearTimeoutSession(config, 10) | PASS
 * 2         | 0        | HITLS_CFG_ClearTimeoutSession(config, 0) | PASS
 * 2         | 1        | HITLS_CFG_ClearTimeoutSession(config, 0) | PASS
 @ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_REMOVE_LOCK_FAILURE_TC021(int operation, int callback)
{
#if defined(HITLS_TLS_FEATURE_SESSION_CACHE_CB) && defined(HITLS_TLS_FEATURE_SESSION_ID)
    HITLS_Config *config = NULL;
    HITLS_Session *sess = NULL;

    FRAME_Init();
    ClearSessionMgmtState();
    config = HITLS_CFG_NewTLS12Config();
    sess = SessionMgmtNewSession(1, true);
    ASSERT_TRUE(config != NULL && sess != NULL);
    SESSMGR_InsertSession(config->sessMgr, sess, true);
    ASSERT_EQ(BSL_HASH_Size(config->sessMgr->hash), 1);
    if (callback) {
        ASSERT_EQ(HITLS_CFG_SetSessionRemoveCb(config, TestSessionMgmtRemoveCb), HITLS_SUCCESS);
    }
    g_removeFailedLock = config->sessMgr->lock;
    STUB_REPLACE(BSL_SAL_ThreadWriteLock, SessionMgmtWriteLockFail);
    if (operation == 0) {
        ASSERT_EQ(HITLS_CFG_RemoveSession(config, sess), BSL_SAL_ERR_UNKNOWN);
    } else {
        ASSERT_EQ(HITLS_CFG_ClearTimeoutSession(config, operation == 2 ? 0 : 10), BSL_SAL_ERR_UNKNOWN);
    }
    STUB_RESTORE(BSL_SAL_ThreadWriteLock);
    ASSERT_EQ(BSL_HASH_Size(config->sessMgr->hash), 1);
    ASSERT_TRUE(HITLS_SESS_IsResumable(sess));
    ASSERT_EQ(sess->references, 2);
    ASSERT_TRUE(!g_sessionMgmtRemoveCbCalled);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SAL_ERR_UNKNOWN);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    STUB_RESTORE(BSL_SAL_ThreadWriteLock);
    g_removeFailedLock = NULL;
    HITLS_SESS_Free(sess);
    HITLS_CFG_FreeConfig(config);
    ClearSessionMgmtState();
#else
    (void)operation;
    (void)callback;
    SKIP_TEST();
#endif
}
/* END_CASE */

/** @
 * @test UT_SESSION_MGMT_REMOVE_LIST_SIZE_TC022
 * @precon nan
 * @brief Check the removal list element size during timeout and full cache clearing.
 * @expect The list uses pointer-sized elements and the callback receives a valid session.
 @ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_REMOVE_LIST_SIZE_TC022(int clearTime)
{
#if defined(HITLS_TLS_FEATURE_SESSION_CACHE_CB) && defined(HITLS_TLS_FEATURE_SESSION_ID)
    HITLS_Config *config = NULL;
    HITLS_Session *sess = NULL;

    FRAME_Init();
    ClearSessionMgmtState();
    g_removeListDataSize = -1;
    config = HITLS_CFG_NewTLS12Config();
    sess = SessionMgmtNewSession(1, true);
    ASSERT_TRUE(config != NULL && sess != NULL);
    ASSERT_EQ(HITLS_CFG_SetSessionRemoveCb(config, TestSessionMgmtRemoveCb), HITLS_SUCCESS);
    SESSMGR_InsertSession(config->sessMgr, sess, true);
    ASSERT_EQ(BSL_HASH_Size(config->sessMgr->hash), 1);

    STUB_REPLACE(BSL_LIST_New, SessionMgmtListNew);
    ASSERT_EQ(HITLS_CFG_ClearTimeoutSession(config, clearTime), HITLS_SUCCESS);
    STUB_RESTORE(BSL_LIST_New);
    ASSERT_EQ(g_removeListDataSize, sizeof(HITLS_Session *));
    ASSERT_EQ(BSL_HASH_Size(config->sessMgr->hash), 0);
    ASSERT_TRUE(g_sessionMgmtRemoveCbCalled);
    ASSERT_TRUE(g_sessionMgmtRemoveCbCanQueryCache);
    ASSERT_TRUE(g_sessionMgmtRemoveCbHasValidSession);
    ASSERT_TRUE(g_sessionMgmtLastRemovedSession == sess);
    ASSERT_EQ(sess->references, 1);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    STUB_RESTORE(BSL_LIST_New);
    HITLS_SESS_Free(sess);
    HITLS_CFG_FreeConfig(config);
    ClearSessionMgmtState();
#else
    (void)clearTime;
    SKIP_TEST();
#endif
}
/* END_CASE */

/** @
* @test     UT_SESSION_MGMT_CLEAR_TIMEOUT_BASIC_TC001
* @title    Test basic timeout session clearing functionality.
*
* @brief    1. Create TLS config and establish connection to generate session
*           2. Make session timeout by setting past time
*           3. Call HITLS_CFG_ClearTimeoutSession to clear timeout sessions
*           4. Verify timeout sessions are cleared
* @expect   1. Session is generated successfully
*           2. Timeout session is identified and cleared
*           3. Cache size decreases correctly
@ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_CLEAR_TIMEOUT_BASIC_TC001()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearSessionMgmtState();

    /* Enable session cache */
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_SERVER), HITLS_SUCCESS);
    /* Create connection to generate session */
    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    HITLS_SetSessionTicketSupport(server->ssl, false);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Verify session is in cache */
    ASSERT_TRUE(BSL_HASH_Size(server->ssl->globalConfig->sessMgr->hash) > 0);

    /* Clear timeout sessions using future time (all current sessions should be considered timeout) */
    uint64_t futureTime = (uint64_t)time(NULL) + 86400; /* 24 hours in future */
    ASSERT_EQ(HITLS_CFG_ClearTimeoutSession(config, futureTime), HITLS_SUCCESS);

    /* Verify cache is cleared */
    ASSERT_EQ(BSL_HASH_Size(server->ssl->globalConfig->sessMgr->hash), 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    ClearSessionMgmtState();
}
/* END_CASE */

/** @
* @test     UT_SESSION_MGMT_CLEAR_TIMEOUT_PARAM_TC002
* @title    Test parameter validation for HITLS_CFG_ClearTimeoutSession.
*
* @brief    1. Test NULL config parameter
*           2. Test invalid time parameters
*           3. Test valid parameters
* @expect   1. NULL config returns HITLS_NULL_INPUT
*           2. Invalid parameters handled correctly
*           3. Valid parameters return HITLS_SUCCESS
@ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_CLEAR_TIMEOUT_PARAM_TC002()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearSessionMgmtState();

    uint64_t currentTime = (uint64_t)time(NULL);

    /* Test NULL config */
    ASSERT_EQ(HITLS_CFG_ClearTimeoutSession(NULL, currentTime), HITLS_NULL_INPUT);

    /* Test valid parameters */
    ASSERT_EQ(HITLS_CFG_ClearTimeoutSession(config, currentTime), HITLS_SUCCESS);

    /* Test with zero time */
    ASSERT_EQ(HITLS_CFG_ClearTimeoutSession(config, 0), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    ClearSessionMgmtState();
}
/* END_CASE */

/** @
* @test     UT_SESSION_MGMT_CLEAR_NO_TIMEOUT_TC003
* @title    Test clearing when no sessions are timeout.
*
* @brief    1. Create sessions that are not timeout
*           2. Call clear timeout with current time
*           3. Verify no sessions are cleared
* @expect   1. All sessions remain in cache
*           2. Cache size unchanged
*           3. Interface returns success
@ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_CLEAR_NO_TIMEOUT_TC003()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearSessionMgmtState();

    /* Enable session cache */
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_SERVER), HITLS_SUCCESS);

    /* Create connection to generate session */
    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    HITLS_SetSessionTicketSupport(server->ssl, false);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Get initial cache size */
    uint32_t initialCacheSize = BSL_HASH_Size(client->ssl->globalConfig->sessMgr->hash);
    ASSERT_TRUE(initialCacheSize > 0);

    /* Clear with current time (no sessions should be timeout yet) */
    uint64_t currentTime = (uint64_t)time(NULL);
    ASSERT_EQ(HITLS_CFG_ClearTimeoutSession(config, currentTime), HITLS_SUCCESS);

    /* Verify cache size unchanged */
    uint32_t afterCacheSize = BSL_HASH_Size(client->ssl->globalConfig->sessMgr->hash);
    ASSERT_EQ(afterCacheSize, initialCacheSize);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    ClearSessionMgmtState();
}
/* END_CASE */

/** @
* @test     UT_SESSION_MGMT_CLEAR_EXTERNAL_CALLBACK_TC005
* @title    Test external cache callback notification during timeout clearing.
*
* @brief    1. Set session remove callback
*           2. Create sessions and make them timeout
*           3. Clear timeout sessions
*           4. Verify remove callback is called
* @expect   1. Remove callback is triggered for each cleared session
*           2. Callback parameters are correct
@ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_CLEAR_EXTERNAL_CALLBACK_TC005()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearSessionMgmtState();

    /* Enable session cache and set remove callback */
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_SERVER), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionRemoveCb(config, TestSessionMgmtRemoveCb), HITLS_SUCCESS);

    /* Create connection to generate session */
    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    HITLS_SetSessionTicketSupport(server->ssl, false);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    /* Clear sessions using future time to trigger timeout */
    uint64_t futureTime = (uint64_t)time(NULL) + 86400; /* 24 hours in future */
    ASSERT_EQ(HITLS_CFG_ClearTimeoutSession(config, futureTime), HITLS_SUCCESS);

    /* Verify remove callback was called */
    ASSERT_TRUE(g_sessionMgmtRemoveCbCalled);
    ASSERT_TRUE(g_sessionMgmtRemoveCbCanQueryCache);
    ASSERT_TRUE(g_sessionMgmtRemoveCbHasValidSession);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    ClearSessionMgmtState();
}
/* END_CASE */

/** @
* @test     UT_SESSION_MGMT_REMOVE_SESSION_BASIC_TC006
* @title    Test basic session removal functionality.
*
* @brief    1. Create config and generate session
*           2. Call HITLS_CFG_RemoveSession to remove specific session
*           3. Verify session is removed from cache
* @expect   1. Session is successfully removed
*           2. Cache size decreases
*           3. Removed session cannot be found
@ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_REMOVE_SESSION_BASIC_TC006()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearSessionMgmtState();

    /* Enable session cache */
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_SERVER), HITLS_SUCCESS);

    /* Create connection to generate session */
    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    HITLS_SetSessionTicketSupport(server->ssl, false);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    HITLS_Session *session = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(session != NULL);

    /* Get initial cache size */
    uint32_t initialCacheSize = BSL_HASH_Size(client->ssl->globalConfig->sessMgr->hash);
    ASSERT_TRUE(initialCacheSize > 0);

    /* Remove the session */
    ASSERT_EQ(HITLS_CFG_RemoveSession(config, session), HITLS_SUCCESS);

    /* Verify cache size decreased */
    uint32_t afterCacheSize = BSL_HASH_Size(client->ssl->globalConfig->sessMgr->hash);
    ASSERT_EQ(afterCacheSize, initialCacheSize - 1);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(session);
    ClearSessionMgmtState();
}
/* END_CASE */

/** @
* @test     UT_SESSION_MGMT_REMOVE_SESSION_PARAM_TC007
* @title    Test parameter validation for HITLS_CFG_RemoveSession.
*
* @brief    1. Test NULL config parameter
*           2. Test NULL session parameter
*           3. Test valid parameters
* @expect   1. NULL parameters return HITLS_NULL_INPUT
*           2. Valid parameters return appropriate result
@ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_REMOVE_SESSION_PARAM_TC007()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearSessionMgmtState();

    /* Create a dummy session for testing */
    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    HITLS_SetSessionTicketSupport(server->ssl, false);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    HITLS_Session *session = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(session != NULL);

    /* Test NULL config */
    ASSERT_EQ(HITLS_CFG_RemoveSession(NULL, session), HITLS_NULL_INPUT);

    /* Test NULL session */
    ASSERT_EQ(HITLS_CFG_RemoveSession(config, NULL), HITLS_NULL_INPUT);

    /* Test valid parameters */
    ASSERT_EQ(HITLS_CFG_RemoveSession(config, session), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(session);
    ClearSessionMgmtState();
}
/* END_CASE */

/** @
* @test     UT_SESSION_MGMT_REMOVE_NOT_FOUND_TC008
* @title    Test removing non-existent session.
*
* @brief    1. Create session that is not in cache
*           2. Try to remove the non-existent session
*           3. Verify appropriate error is returned
* @expect   1. Interface returns HITLS_SESS_ERR_NOT_FOUND
*           2. Cache state remains unchanged
@ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_REMOVE_NOT_FOUND_TC008()
{
    FRAME_Init();
    HITLS_Config *config1 = HITLS_CFG_NewTLS12Config();
    HITLS_Config *config2 = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config1 != NULL && config2 != NULL);

    ClearSessionMgmtState();

    /* Enable session cache on both configs */
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config1, HITLS_SESS_CACHE_SERVER), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config2, HITLS_SESS_CACHE_SERVER), HITLS_SUCCESS);

    /* Create session in config2 but try to remove from config1 */
    FRAME_LinkObj *client = FRAME_CreateLink(config2, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config2, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    HITLS_Session *session = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(session != NULL);

    /* Try to remove session from config1 (session doesn't exist there) */
    ASSERT_EQ(HITLS_CFG_RemoveSession(config1, session), HITLS_SESS_ERR_NOT_FOUND);

EXIT:
    HITLS_CFG_FreeConfig(config1);
    HITLS_CFG_FreeConfig(config2);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(session);
    ClearSessionMgmtState();
}
/* END_CASE */

/** @
* @test     UT_SESSION_MGMT_REMOVE_CALLBACK_TC010
* @title    Test external cache callback notification during session removal.
*
* @brief    1. Set session remove callback
*           2. Remove session
*           3. Verify callback is called with correct parameters
* @expect   1. Remove callback is triggered
*           2. Callback receives correct session parameter
@ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_REMOVE_CALLBACK_TC010()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearSessionMgmtState();

    /* Enable session cache and set remove callback */
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_SERVER), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionRemoveCb(config, TestSessionMgmtRemoveCb), HITLS_SUCCESS);

    /* Create connection and session */
    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    HITLS_SetSessionTicketSupport(server->ssl, false);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    HITLS_Session *session = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(session != NULL);

    /* Remove session and verify callback */
    ASSERT_EQ(HITLS_CFG_RemoveSession(config, session), HITLS_SUCCESS);
    ASSERT_TRUE(g_sessionMgmtRemoveCbCalled);
    ASSERT_TRUE(g_sessionMgmtRemoveCbCanQueryCache);
    ASSERT_TRUE(g_sessionMgmtRemoveCbHasValidSession);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(session);
    ClearSessionMgmtState();
}
/* END_CASE */

/** @
* @test     UT_SESSION_MGMT_GET_TIMEOUT_BASIC_TC012
* @title    Test basic session timeout retrieval functionality.
*
* @brief    1. Create session
*           2. Call HITLS_SESS_GetTimeout to get timeout value
*           3. Verify returned timeout value is reasonable
* @expect   1. Timeout value is retrieved successfully
*           2. Value is greater than 0
*           3. Value matches expected timeout setting
@ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_GET_TIMEOUT_BASIC_TC012()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearSessionMgmtState();

    /* Create connection and session */
    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    HITLS_Session *session = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(session != NULL);

    /* Get timeout value */
    uint64_t timeout = HITLS_SESS_GetTimeout(session);
    ASSERT_TRUE(timeout > 0);

    /* Timeout should be reasonable (between 1 second and 1 year) */
    ASSERT_TRUE(timeout >= 1 && timeout <= 365 * 24 * 3600);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(session);
    ClearSessionMgmtState();
}
/* END_CASE */

/** @
* @test     UT_SESSION_MGMT_GET_TIMEOUT_PARAM_TC013
* @title    Test parameter validation for HITLS_SESS_GetTimeout.
*
* @brief    1. Test NULL session parameter
*           2. Test valid session parameter
* @expect   1. NULL session returns error indicator
*           2. Valid session returns proper timeout value
@ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_GET_TIMEOUT_PARAM_TC013()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearSessionMgmtState();

    /* Test NULL session */
    uint64_t timeout = HITLS_SESS_GetTimeout(NULL);
    ASSERT_EQ(timeout, 0);

    /* Test with valid session */
    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    HITLS_SetSessionTicketSupport(server->ssl, false);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    HITLS_Session *session = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(session != NULL);

    timeout = HITLS_SESS_GetTimeout(session);
    ASSERT_TRUE(timeout > 0);

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(session);
    ClearSessionMgmtState();
}
/* END_CASE */

/** @
* @test     UT_SESSION_MGMT_LIFECYCLE_INTEGRATION_TC019
* @title    Test complete session lifecycle management integration.
*
* @brief    1. Create session and get its timeout
*           2. Verify session is active
*           3. Clear timeout sessions (should not affect active session)
*           4. Remove session explicitly
*           5. Verify session is gone
* @expect   1. Complete lifecycle works correctly
*           2. All interfaces cooperate properly
*           3. Resources are properly managed
@ */
/* BEGIN_CASE */
void UT_SESSION_MGMT_LIFECYCLE_INTEGRATION_TC019()
{
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    ClearSessionMgmtState();

    /* Enable session cache */
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_SERVER), HITLS_SUCCESS);

    /* Create session */
    FRAME_LinkObj *client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);
    HITLS_SetSessionTicketSupport(server->ssl, false);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    HITLS_Session *session = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(session != NULL);

    /* Step 1: Get timeout and verify it's reasonable */
    uint64_t timeout = HITLS_SESS_GetTimeout(session);
    ASSERT_TRUE(timeout > 0);

    /* Step 2: Verify session is in cache */
    uint32_t cacheSize = BSL_HASH_Size(client->ssl->globalConfig->sessMgr->hash);
    ASSERT_TRUE(cacheSize > 0);

    /* Step 3: Clear timeout sessions with current time (should not clear active session) */
    uint64_t currentTime = (uint64_t)time(NULL);
    ASSERT_EQ(HITLS_CFG_ClearTimeoutSession(config, currentTime), HITLS_SUCCESS);

    /* Verify session still exists */
    uint32_t afterClearSize = BSL_HASH_Size(client->ssl->globalConfig->sessMgr->hash);
    ASSERT_EQ(afterClearSize, cacheSize);

    /* Step 4: Remove session explicitly */
    ASSERT_EQ(HITLS_CFG_RemoveSession(config, session), HITLS_SUCCESS);

    /* Step 5: Verify session is removed */
    uint32_t finalSize = BSL_HASH_Size(client->ssl->globalConfig->sessMgr->hash);
    ASSERT_EQ(finalSize, cacheSize - 1);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_SESS_Free(session);
    ClearSessionMgmtState();
}
/* END_CASE */

/** @
 * @test UT_EXTERNAL_CACHE_GET_CB_VALIDITY_TC006
 * @precon nan
 * @brief Look up valid and expired external sessions with both callback ownership modes.
 * @expect Only valid sessions are returned and stored internally.
 @ */
/* BEGIN_CASE */
void UT_EXTERNAL_CACHE_GET_CB_VALIDITY_TC006(int expired, int copy, int noStore)
{
#if defined(HITLS_TLS_FEATURE_SESSION_CACHE_CB) && defined(HITLS_TLS_FEATURE_SESSION_ID)
    HITLS_Config *config = NULL;
    HITLS_Ctx *ctx = NULL;
    HITLS_Session *session = NULL;
    HITLS_Session *found = NULL;
    uint8_t id[32] = {1};

    FRAME_Init();
    ClearExternalCache();
    config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(config, HITLS_SESS_CACHE_SERVER |
                                                        (noStore ? HITLS_SESS_DISABLE_INTERNAL_STORE : 0)),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionGetCb(config, TestSessionGetCb), HITLS_SUCCESS);
    ctx = HITLS_New(config);
    session = HITLS_SESS_New();
    ASSERT_TRUE(ctx != NULL && session != NULL);
    ASSERT_EQ(HITLS_SESS_SetSessionId(session, id, sizeof(id)), HITLS_SUCCESS);
    ASSERT_EQ(SESS_SetStartTime(session, expired ? 1 : (uint64_t)BSL_SAL_CurrentSysTimeGet()), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SESS_SetTimeout(session, expired ? 1 : 3600), HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_SESS_IsResumable(session));
    StoreSessionInExternalCache(session);
    g_copyParamValue = copy;
    found = SESSMGR_Find(ctx, id, sizeof(id));
    ASSERT_TRUE(g_sessionGetCbCalled);
    ASSERT_EQ(found != NULL, !expired);
    ASSERT_EQ(SESSMGR_HasMacthSessionId(ctx->globalConfig->sessMgr, id, sizeof(id)), !expired && !noStore);
EXIT:
    HITLS_SESS_Free(found);
    HITLS_SESS_Free(session);
    HITLS_Free(ctx);
    HITLS_CFG_FreeConfig(config);
    ClearExternalCache();
#else
    (void)expired;
    (void)copy;
    (void)noStore;
    SKIP_TEST();
#endif
}
/* END_CASE */

#ifdef HITLS_TLS_FEATURE_ALPN
static int32_t RejectResumeAlpn(HITLS_Ctx *ctx, uint8_t **selected, uint8_t *selectedLen,
    uint8_t *protocols, uint32_t protocolsLen, void *arg)
{
    (void)ctx;
    (void)selected;
    (void)selectedLen;
    (void)protocols;
    (void)protocolsLen;
    (void)arg;
    return HITLS_ALPN_ERR_ALERT_FATAL;
}
#endif

/**
 * @brief Restore cached verification results after version and EMS checks.
 * @expect Version/EMS rejection preserves the result; cipher/ALPN rejection retains the cached result.
 * @precon TLS 1.2 session IDs and ALPN are enabled.
 */
/* BEGIN_CASE */
void SDV_TLS_SESSION_RESUME_VERIFY_RESULT_TC001(int rejectReason, int cachedFailure)
{
#if defined(HITLS_TLS_PROTO_TLS12) && defined(HITLS_TLS_FEATURE_SESSION_ID) && defined(HITLS_TLS_FEATURE_ALPN)
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Config *clientConfig = NULL;
    HITLS_Config *serverConfig = NULL;
    HITLS_Session *session = NULL;
    HITLS_Session *cached = NULL;
    HITLS_ERROR cachedResult = cachedFailure ? HITLS_CERT_ERR_VERIFY_CERT_CHAIN : 0;
    HITLS_ERROR priorResult = cachedFailure ? 0 : HITLS_CERT_ERR_VERIFY_CERT_CHAIN;
    HITLS_ERROR actual = 0;
    uint16_t cipher = HITLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    FRAME_Init();
    clientConfig = HITLS_CFG_NewTLS12Config();
    serverConfig = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);
    ASSERT_EQ(HITLS_CFG_SetSessionTicketSupport(clientConfig, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionTicketSupport(serverConfig, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(serverConfig, HITLS_SESS_CACHE_SERVER), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCipherSuites(clientConfig, &cipher, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCipherSuites(serverConfig, &cipher, 1), HITLS_SUCCESS);
    if (rejectReason == HITLS_MSG_HANDLE_INVALID_EXTENDED_MASTER_SECRET) {
        ASSERT_EQ(HITLS_CFG_SetExtendedMasterSecretMode(clientConfig, HITLS_EMS_MODE_FORBID), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetExtendedMasterSecretMode(serverConfig, HITLS_EMS_MODE_FORBID), HITLS_SUCCESS);
    }
    client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    session = HITLS_GetDupSession(client->ssl);
    cached = HITLS_GetDupSession(server->ssl);
    ASSERT_TRUE(session != NULL && cached != NULL);
    ASSERT_EQ(SESS_SetVerifyResult(cached, cachedResult), HITLS_SUCCESS);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    if (rejectReason == HITLS_MSG_HANDLE_ILLEGAL_VERSION) {
        ASSERT_EQ(HITLS_SESS_SetProtocolVersion(cached, HITLS_VERSION_TLS13), HITLS_SUCCESS);
    } else if (rejectReason == HITLS_MSG_HANDLE_ILLEGAL_CIPHER_SUITE) {
        ASSERT_EQ(HITLS_SESS_SetCipherSuite(cached, HITLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384), HITLS_SUCCESS);
    } else if (rejectReason == HITLS_MSG_HANDLE_ALPN_PROTOCOL_NO_MATCH) {
        uint8_t protocols[] = {2, 'h', '2'};
        ASSERT_EQ(HITLS_CFG_SetAlpnProtos(clientConfig, protocols, sizeof(protocols)), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetAlpnProtosSelectCb(serverConfig, RejectResumeAlpn, NULL), HITLS_SUCCESS);
    } else if (rejectReason == HITLS_MSG_HANDLE_INVALID_EXTENDED_MASTER_SECRET) {
        ASSERT_EQ(HITLS_SESS_SetHaveExtMasterSecret(cached, true), HITLS_SUCCESS);
    }

    client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
    server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(HITLS_SetSession(client->ssl, session), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Accept(server->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, TRY_RECV_CLIENT_HELLO), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetVerifyResult(server->ssl, priorResult), HITLS_SUCCESS);
    if (rejectReason == HITLS_SUCCESS) {
        ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
        bool reused = false;
        ASSERT_EQ(HITLS_IsSessionReused(server->ssl, &reused), HITLS_SUCCESS);
        ASSERT_TRUE(reused);
    } else {
        ASSERT_EQ(HITLS_Accept(server->ssl), rejectReason);
    }
    ASSERT_EQ(HITLS_GetVerifyResult(server->ssl, &actual), HITLS_SUCCESS);
    bool rejectedBeforeRestore = rejectReason == HITLS_MSG_HANDLE_ILLEGAL_VERSION ||
        rejectReason == HITLS_MSG_HANDLE_INVALID_EXTENDED_MASTER_SECRET;
    ASSERT_EQ(actual, rejectedBeforeRestore ? priorResult : cachedResult);
    ASSERT_EQ(SESS_GetVerifyResult(cached), cachedResult);
EXIT:
    HITLS_SESS_Free(session);
    HITLS_SESS_Free(cached);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
#else
    (void)rejectReason;
    (void)cachedFailure;
    SKIP_TEST();
EXIT:
    return;
#endif
}
/* END_CASE */

static int32_t RejectSessionPeerCert(HITLS_CERT_StoreCtx *storeCtx, void *arg)
{
    (void)storeCtx;
    (void)arg;
    return 0;
}

/**
 * @brief Preserve peer verification results across repeated session resumptions.
 * @expect Results survive copying, serialization and resumption; connection overrides do not alter sessions.
 * @precon Session resumption and certificate verification callbacks are enabled.
 */
/* BEGIN_CASE */
void SDV_TLS_SESSION_VERIFY_RESULT_TC001(int version, int ticket, int rejectPeer)
{
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Config *clientConfig = NULL;
    HITLS_Config *serverConfig = NULL;
    HITLS_Session *session = NULL;
    HITLS_Session *sessionCopy = NULL;
    uint8_t *encoded = NULL;
    HITLS_ERROR clientResult = 0;
    HITLS_ERROR serverResult = 0;
    FRAME_Init();
    clientConfig = HITLS_CFG_NewTLSConfig();
    serverConfig = HITLS_CFG_NewTLSConfig();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);
    ASSERT_EQ(HITLS_CFG_SetVersion(clientConfig, version, version), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVersion(serverConfig, version, version), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionTicketSupport(clientConfig, ticket), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionTicketSupport(serverConfig, ticket), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(serverConfig,
        ticket ? HITLS_SESS_CACHE_NO : HITLS_SESS_CACHE_SERVER), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(serverConfig, true), HITLS_SUCCESS);
    if (rejectPeer != 0) {
        HITLS_Config *config = rejectPeer == 1 ? clientConfig : serverConfig;
        ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(config, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetCertVerifyCb(config, RejectSessionPeerCert, NULL), HITLS_SUCCESS);
    }

    for (uint32_t round = 0; round < 3; round++) {
        client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
        server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
        ASSERT_TRUE(client != NULL && server != NULL);
        if (round != 0) {
            HITLS_ERROR overridden = clientResult == 0 ? HITLS_CERT_ERR_VERIFY_CERT_CHAIN : 0;
            HITLS_ERROR actual = 0;
            ASSERT_EQ(HITLS_SetVerifyResult(client->ssl, overridden), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_SetSession(client->ssl, NULL), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_GetVerifyResult(client->ssl, &actual), HITLS_SUCCESS);
            ASSERT_EQ(actual, overridden);
            ASSERT_EQ(HITLS_SetSession(client->ssl, session), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_GetVerifyResult(client->ssl, &actual), HITLS_SUCCESS);
            ASSERT_EQ(actual, clientResult);
        }
        ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
        if (version == HITLS_VERSION_TLS13) {
            uint8_t buf[1];
            uint32_t readLen = 0;
            ASSERT_EQ(HITLS_Read(client->ssl, buf, sizeof(buf), &readLen), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
        }
        bool reused = false;
        ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &reused), HITLS_SUCCESS);
        ASSERT_EQ(reused, round != 0);
        ASSERT_EQ(HITLS_IsSessionReused(server->ssl, &reused), HITLS_SUCCESS);
        ASSERT_EQ(reused, round != 0);
        HITLS_ERROR actualClient = 0;
        HITLS_ERROR actualServer = 0;
        ASSERT_EQ(HITLS_GetVerifyResult(client->ssl, &actualClient), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_GetVerifyResult(server->ssl, &actualServer), HITLS_SUCCESS);
        if (round == 0) {
            clientResult = actualClient;
            serverResult = actualServer;
            ASSERT_EQ(clientResult == 0, rejectPeer != 1);
            ASSERT_EQ(serverResult == 0, rejectPeer != 2);
        } else {
            ASSERT_EQ(actualClient, clientResult);
            ASSERT_EQ(actualServer, serverResult);
        }
        ASSERT_EQ(SESS_GetVerifyResult(HITLS_GetSession(client->ssl)), clientResult);
        ASSERT_EQ(SESS_GetVerifyResult(HITLS_GetSession(server->ssl)), serverResult);
        ASSERT_EQ(HITLS_SetVerifyResult(client->ssl,
            clientResult == 0 ? HITLS_CERT_ERR_VERIFY_CERT_CHAIN : 0), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_SetVerifyResult(server->ssl,
            serverResult == 0 ? HITLS_CERT_ERR_VERIFY_CERT_CHAIN : 0), HITLS_SUCCESS);
        ASSERT_EQ(SESS_GetVerifyResult(HITLS_GetSession(client->ssl)), clientResult);
        ASSERT_EQ(SESS_GetVerifyResult(HITLS_GetSession(server->ssl)), serverResult);
        HITLS_SESS_Free(session);
        session = HITLS_GetDupSession(client->ssl);
        ASSERT_TRUE(session != NULL);
        if (round == 0) {
            sessionCopy = SESS_Copy(session);
            ASSERT_TRUE(sessionCopy != NULL);
            ASSERT_EQ(SESS_GetVerifyResult(sessionCopy), clientResult);
        } else if (round == 1) {
            uint32_t encodedLen = 0;
            ASSERT_EQ(HITLS_SESS_Encode(session, NULL, 0, &encodedLen), HITLS_SUCCESS);
            encoded = BSL_SAL_Malloc(encodedLen);
            ASSERT_TRUE(encoded != NULL);
            ASSERT_EQ(HITLS_SESS_Encode(session, encoded, encodedLen, &encodedLen), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_SESS_Decode(&sessionCopy, encoded, encodedLen), HITLS_SUCCESS);
            ASSERT_EQ(SESS_GetVerifyResult(sessionCopy), clientResult);
            BSL_SAL_FREE(encoded);
        }
        if (sessionCopy != NULL) {
            HITLS_SESS_Free(session);
            session = sessionCopy;
            sessionCopy = NULL;
        }
        FRAME_FreeLink(client);
        FRAME_FreeLink(server);
        client = NULL;
        server = NULL;
    }
EXIT:
    BSL_SAL_FREE(encoded);
    HITLS_SESS_Free(sessionCopy);
    HITLS_SESS_Free(session);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
}
/* END_CASE */

#ifdef HITLS_TLS_FEATURE_PHA
static bool SessionCertificateEquals(HITLS_Ctx *ctx, HITLS_CERT_X509 *a, HITLS_CERT_X509 *b)
{
    if (a == NULL || b == NULL) {
        return a == b;
    }
    uint8_t encodedA[4096];
    uint8_t encodedB[4096];
    uint32_t lenA = 0;
    uint32_t lenB = 0;
    if (SAL_CERT_X509Encode(ctx, a, encodedA, sizeof(encodedA), &lenA) != HITLS_SUCCESS ||
        SAL_CERT_X509Encode(ctx, b, encodedB, sizeof(encodedB), &lenB) != HITLS_SUCCESS) {
        return false;
    }
    return lenA == lenB && memcmp(encodedA, encodedB, lenA) == 0;
}

STUB_DEFINE_RET1(HITLS_Session *, SESS_Copy, HITLS_Session *);

static HITLS_Session *g_phaSessionCopyFail;

static HITLS_Session *PhaSessionCopyFail(HITLS_Session *session)
{
    return session == g_phaSessionCopyFail ? NULL : get_real_SESS_Copy()(session);
}
#endif

/**
 * @brief Refresh the peer identity and verification result after PHA on a resumed connection.
 * @expect PHA updates the certificate, chain and result together without altering the original session.
 * @precon TLS 1.3 session tickets and PHA are enabled.
 */
/* BEGIN_CASE */
void SDV_TLS_SESSION_PHA_VERIFY_RESULT_TC001(int rejectPha, int failCopy, int peerMode)
{
#ifdef HITLS_TLS_FEATURE_PHA
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Config *clientConfig = NULL;
    HITLS_Config *serverConfig = NULL;
    HITLS_Session *session = NULL;
    HITLS_Session *beforePha = NULL;
    HITLS_CERT_X509 *initialPeer = NULL;
    HITLS_CERT_X509 *phaPeer = NULL;
    HITLS_CERT_X509 *phaIssuer = NULL;
    HITLS_CERT_X509 *actualPeer = NULL;
    HITLS_ERROR initialResult = rejectPha ? 0 : HITLS_CERT_ERR_VERIFY_CERT_CHAIN;
    HITLS_ERROR phaResult = rejectPha == 1 ? HITLS_CERT_ERR_VERIFY_CERT_CHAIN : 0;
    if (peerMode == 3) {
        phaResult = initialResult;
    }
    uint8_t buf[1] = {0};
    uint32_t readLen = 0;
    FRAME_Init();
    clientConfig = HITLS_CFG_NewTLS13Config();
    serverConfig = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);
    ASSERT_EQ(HITLS_CFG_SetPostHandshakeAuthSupport(clientConfig, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPostHandshakeAuthSupport(serverConfig, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(serverConfig, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetTicketNums(serverConfig, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(serverConfig, !rejectPha), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertVerifyCb(serverConfig, rejectPha ? NULL : RejectSessionPeerCert, NULL), HITLS_SUCCESS);

    for (uint32_t round = 0; round < 3; round++) {
        TestErrClear();
        client = FRAME_CreateLink(clientConfig, BSL_UIO_TCP);
        server = FRAME_CreateLink(serverConfig, BSL_UIO_TCP);
        ASSERT_TRUE(client != NULL && server != NULL);
        if (round != 0) {
            ASSERT_EQ(HITLS_SetSession(client->ssl, session), HITLS_SUCCESS);
        }
        if (round == 0) {
            ASSERT_EQ(HITLS_RemoveCertAndKey(client->ssl), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_LoadCertFile(client->ssl, DEFAULT_CERT_PATH ECDSA_SHA256_EE_PATH,
                TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_LoadKeyFile(client->ssl, DEFAULT_CERT_PATH ECDSA_SHA256_PRIV_PATH,
                TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
        }
        ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Read(client->ssl, buf, sizeof(buf), &readLen), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
        bool reused = false;
        ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &reused), HITLS_SUCCESS);
        ASSERT_EQ(reused, round != 0);
        ASSERT_EQ(HITLS_IsSessionReused(server->ssl, &reused), HITLS_SUCCESS);
        ASSERT_EQ(reused, round != 0);
        HITLS_ERROR actual = 0;
        ASSERT_EQ(HITLS_GetVerifyResult(server->ssl, &actual), HITLS_SUCCESS);
        ASSERT_EQ(actual, round < 2 ? initialResult : phaResult);
        ASSERT_EQ(SESS_GetVerifyResult(HITLS_GetSession(server->ssl)), actual);
        if (round == 0) {
            initialPeer = HITLS_GetPeerCertificate(server->ssl);
            ASSERT_TRUE(initialPeer != NULL);
        } else {
            actualPeer = HITLS_GetPeerCertificate(server->ssl);
            HITLS_CERT_X509 *expected = round == 1 ? initialPeer : phaPeer;
            if (round == 2 && (peerMode == 2 || peerMode == 3)) {
                expected = NULL;
            }
            ASSERT_TRUE(SessionCertificateEquals(server->ssl, actualPeer, expected));
            SAL_CERT_X509Free(actualPeer);
            actualPeer = NULL;
        }

        if (round == 1) {
            beforePha = HITLS_GetDupSession(server->ssl);
            ASSERT_TRUE(beforePha != NULL);
            ASSERT_EQ(HITLS_SESS_SetUserData(beforePha, &rejectPha), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_RemoveCertAndKey(client->ssl), HITLS_SUCCESS);
            if (peerMode != 3) {
                const char *certFile = peerMode == 0 ? DEFAULT_CERT_PATH ECDSA_SHA256_EE_PATH :
                    DEFAULT_CERT_PATH ECDSA_SHA384_EE_PATH;
                const char *keyFile = peerMode == 0 ? DEFAULT_CERT_PATH ECDSA_SHA256_PRIV_PATH :
                    DEFAULT_CERT_PATH ECDSA_SHA384_PRIV_PATH;
                const char *issuerFile = DEFAULT_CERT_PATH ECDSA_SHA_CHAIN_PATH;
                ASSERT_EQ(HITLS_LoadCertFile(client->ssl, certFile, TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
                ASSERT_EQ(HITLS_LoadKeyFile(client->ssl, keyFile, TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
                phaPeer = SAL_CERT_X509Ref(client->ssl->config.tlsConfig.certMgrCtx,
                    HITLS_GetCertificate(client->ssl));
                ASSERT_TRUE(phaPeer != NULL);
                ASSERT_EQ(SessionCertificateEquals(server->ssl, initialPeer, phaPeer), peerMode == 0);
                phaIssuer = HITLS_CFG_ParseCert(clientConfig, (const uint8_t *)issuerFile, strlen(issuerFile),
                    TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_ASN1);
                ASSERT_TRUE(phaIssuer != NULL);
                ASSERT_EQ(HITLS_CFG_AddChainCert(&client->ssl->config.tlsConfig, phaIssuer, true), HITLS_SUCCESS);
            }
            ASSERT_EQ(HITLS_SetKeepPeerCertificate(server->ssl, peerMode != 2), HITLS_SUCCESS);
            if (failCopy) {
                g_phaSessionCopyFail = beforePha;
                STUB_REPLACE(SESS_Copy, PhaSessionCopyFail);
            }
            ASSERT_EQ(HITLS_VerifyClientPostHandshake(server->ssl), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_Accept(server->ssl), HITLS_SUCCESS);
            ASSERT_EQ(server->ssl->phaState, PHA_REQUESTED);
            ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
            for (uint32_t i = 0; i < 8 && server->ssl->phaState == PHA_REQUESTED; i++) {
                int32_t ret = HITLS_Read(client->ssl, buf, sizeof(buf), &readLen);
                ASSERT_TRUE(ret == HITLS_REC_NORMAL_IO_BUSY || ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY);
                ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
                ret = HITLS_Read(server->ssl, buf, sizeof(buf), &readLen);
                if (failCopy && ret == HITLS_MEMALLOC_FAIL) {
                    ASSERT_TRUE(HITLS_GetSession(server->ssl) == beforePha);
                    ASSERT_EQ(SESS_GetVerifyResult(beforePha), initialResult);
                    ASSERT_TRUE(SessionCertificateEquals(server->ssl, beforePha->peerCert->cert, initialPeer));
                    ASSERT_TRUE(HITLS_SESS_GetUserData(beforePha) == &rejectPha);
                    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_MEMALLOC_FAIL);
                    ASSERT_TRUE(TestIsErrStackEmpty());
                    goto EXIT;
                }
                ASSERT_TRUE(ret == HITLS_REC_NORMAL_IO_BUSY || ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY);
                ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
            }
            ASSERT_EQ(failCopy, 0);
            ASSERT_EQ(server->ssl->phaState, PHA_EXTENSION);
            ASSERT_EQ(client->ssl->phaState, PHA_EXTENSION);
            ASSERT_EQ(server->ssl->state, CM_STATE_TRANSPORTING);
            ASSERT_EQ(client->ssl->state, CM_STATE_TRANSPORTING);
            ASSERT_TRUE(server->ssl->hsCtx == NULL);
            ASSERT_EQ(HITLS_Read(client->ssl, buf, sizeof(buf), &readLen), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
            ASSERT_EQ(HITLS_GetVerifyResult(server->ssl, &actual), HITLS_SUCCESS);
            ASSERT_EQ(actual, phaResult);
            ASSERT_EQ(SESS_GetVerifyResult(HITLS_GetSession(server->ssl)), phaResult);
            ASSERT_EQ(SESS_GetVerifyResult(beforePha), initialResult);
            ASSERT_TRUE(HITLS_GetSession(server->ssl) != beforePha);
            ASSERT_TRUE(HITLS_SESS_GetUserData(HITLS_GetSession(server->ssl)) == &rejectPha);
            ASSERT_TRUE(HITLS_SESS_GetUserData(beforePha) == &rejectPha);
            actualPeer = HITLS_GetPeerCertificate(server->ssl);
            ASSERT_TRUE(SessionCertificateEquals(server->ssl, actualPeer,
                peerMode == 2 || peerMode == 3 ? NULL : phaPeer));
            SAL_CERT_X509Free(actualPeer);
            actualPeer = NULL;
            ASSERT_TRUE(SessionCertificateEquals(server->ssl, beforePha->peerCert->cert, initialPeer));
            HITLS_CERT_Chain *chain = HITLS_GetPeerCertChain(server->ssl);
            if (peerMode == 2 || peerMode == 3) {
                ASSERT_TRUE(chain == NULL);
            } else {
                ASSERT_TRUE(chain != NULL && BSL_LIST_COUNT(chain) >= 2);
                ASSERT_TRUE(SessionCertificateEquals(server->ssl, BSL_LIST_GetData(BSL_LIST_FirstNode(chain)),
                    phaPeer));
                ASSERT_TRUE(SessionCertificateEquals(server->ssl, BSL_LIST_GetData(BSL_LIST_LastNode(chain)),
                    phaIssuer));
            }
        }
        if ((round == 0 && !rejectPha) || (round == 1 && rejectPha == 1 && peerMode != 3)) {
            ASSERT_TRUE(TestIsErrStackNotEmpty());
        } else {
            ASSERT_TRUE(TestIsErrStackEmpty());
        }
        HITLS_SESS_Free(session);
        session = HITLS_GetDupSession(client->ssl);
        ASSERT_TRUE(session != NULL);
        FRAME_FreeLink(client);
        FRAME_FreeLink(server);
        client = NULL;
        server = NULL;
        if (round == 0) {
            ASSERT_EQ(HITLS_CFG_SetPostHandshakeAuthSupport(serverConfig, true), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(serverConfig, rejectPha == 1), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_CFG_SetCertVerifyCb(serverConfig, rejectPha == 1 ? RejectSessionPeerCert : NULL, NULL),
                HITLS_SUCCESS);
        }
    }
EXIT:
    STUB_RESTORE(SESS_Copy);
    g_phaSessionCopyFail = NULL;
    SAL_CERT_X509Free(actualPeer);
    SAL_CERT_X509Free(phaIssuer);
    SAL_CERT_X509Free(phaPeer);
    SAL_CERT_X509Free(initialPeer);
    HITLS_SESS_Free(beforePha);
    HITLS_SESS_Free(session);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
#else
    (void)rejectPha;
    (void)failCopy;
    (void)peerMode;
    SKIP_TEST();
EXIT:
    return;
#endif
}
/* END_CASE */

#ifdef HITLS_TLS_MTC
#define MTC_TEST_CERT_DIR "../testdata/cert/mtc/"

typedef struct {
    uint8_t *data;
    uint32_t len;
    uint32_t cap;
} TlsMtcDerBuf;

static void TlsMtcDerFree(TlsMtcDerBuf *b)
{
    BSL_SAL_FREE(b->data);
    b->len = 0;
    b->cap = 0;
}

static bool TlsMtcDerReserve(TlsMtcDerBuf *b, uint32_t extra)
{
    if (b->len + extra <= b->cap) {
        return true;
    }
    uint32_t newCap = (b->cap == 0) ? 256u : b->cap * 2u;
    while (newCap < b->len + extra) {
        newCap *= 2u;
    }
    uint8_t *p = (uint8_t *)BSL_SAL_Malloc(newCap);
    if (p == NULL) {
        return false;
    }
    if (b->len > 0) {
        (void)memcpy(p, b->data, b->len);
    }
    BSL_SAL_FREE(b->data);
    b->data = p;
    b->cap = newCap;
    return true;
}

static bool TlsMtcDerAppendRaw(TlsMtcDerBuf *b, const uint8_t *src, uint32_t len)
{
    if (!TlsMtcDerReserve(b, len)) {
        return false;
    }
    if (len > 0) {
        (void)memcpy(b->data + b->len, src, len);
        b->len += len;
    }
    return true;
}

static bool TlsMtcDerAppendTlv(TlsMtcDerBuf *b, uint8_t tag, const uint8_t *val, uint32_t len)
{
    uint8_t hdr[5];
    uint32_t hlen = 0;
    hdr[hlen++] = tag;
    if (len < 0x80u) {
        hdr[hlen++] = (uint8_t)len;
    } else if (len <= 0xFFu) {
        hdr[hlen++] = 0x81u;
        hdr[hlen++] = (uint8_t)len;
    } else {
        hdr[hlen++] = 0x82u;
        hdr[hlen++] = (uint8_t)(len >> 8);
        hdr[hlen++] = (uint8_t)len;
    }
    return TlsMtcDerAppendRaw(b, hdr, hlen) && TlsMtcDerAppendRaw(b, val, len);
}

static bool TlsMtcExtractFirstChildTlv(const uint8_t *seqDer, uint32_t seqDerLen,
    const uint8_t **childOut, uint32_t *childLenOut)
{
    if (seqDerLen < 4u || seqDer[0] != 0x30u) {
        return false;
    }
    uint32_t off = 2u;
    if ((seqDer[1] & 0x80u) != 0) {
        off += (seqDer[1] & 0x7Fu);
    }
    if (off + 2u > seqDerLen) {
        return false;
    }
    uint32_t cHdr = 2u;
    uint32_t cVal = seqDer[off + 1u];
    if ((cVal & 0x80u) != 0) {
        uint32_t n = cVal & 0x7Fu;
        if (n == 0 || n > 2u || off + 2u + n > seqDerLen) {
            return false;
        }
        cVal = 0;
        for (uint32_t i = 0; i < n; i++) {
            cVal = (cVal << 8) | seqDer[off + 2u + i];
        }
        cHdr += n;
    }
    if (off + cHdr + cVal > seqDerLen) {
        return false;
    }
    *childOut = seqDer + off;
    *childLenOut = cHdr + cVal;
    return true;
}

static uint32_t TlsMtcBuildPropsBlob(const uint8_t *anchorId, uint32_t anchorIdLen,
    const uint8_t *pattern, uint32_t patternLen, uint8_t *out, uint32_t outCap)
{
    uint32_t prop1Len = (pattern != NULL && patternLen > 0) ? (4u + 2u + 1u + patternLen) : 0u;
    uint32_t totalLen = 4u + anchorIdLen + prop1Len;
    if (2u + totalLen > outCap) {
        return 0;
    }
    uint32_t off = 0;
    BSL_Uint16ToByte((uint16_t)totalLen, &out[off]);
    off += 2u;
    BSL_Uint16ToByte(0u, &out[off]);
    off += 2u;
    BSL_Uint16ToByte((uint16_t)anchorIdLen, &out[off]);
    off += 2u;
    (void)memcpy(&out[off], anchorId, anchorIdLen);
    off += anchorIdLen;
    if (prop1Len > 0) {
        BSL_Uint16ToByte(1u, &out[off]);
        off += 2u;
        BSL_Uint16ToByte((uint16_t)(2u + 1u + patternLen), &out[off]);
        off += 2u;
        BSL_Uint16ToByte((uint16_t)(1u + patternLen), &out[off]);
        off += 2u;
        out[off++] = (uint8_t)patternLen;
        (void)memcpy(&out[off], pattern, patternLen);
        off += patternLen;
    }
    return off;
}

/* Build a 1-leaf [0, 1) landmark MTC cert with caller-chosen serial and issuer DN
 * (if caId == NULL, uses a plain CN issuer DN). Computes 1-leaf root hash when rootHashOut != NULL. */
static bool BuildVerifiableLandmarkMtcCertEx(CRYPT_PKEY_ParaId curveId, CRYPT_MD_AlgId hashAlg,
    uint64_t serialNum, const uint8_t *caId, uint32_t caIdLen,
    HITLS_X509_Cert **certOut, CRYPT_EAL_PkeyCtx **keyOut,
    uint8_t *rootHashOut, uint32_t *rootHashLenOut)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t mtcAlgDer[] = {0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43};
    static const uint8_t rdnaOid[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03};
    static const uint8_t cnOid[] = {0x55, 0x04, 0x03};
    static const uint8_t badIssuerCn[] = {'b', 'a', 'd', '-', 'i', 's', 's', 'u', 'e', 'r'};
    static const uint8_t validityDer[] = {
        0x30, 0x1E,
        0x17, 0x0D, '2', '0', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
        0x17, 0x0D, '4', '9', '1', '2', '3', '1', '2', '3', '5', '9', '5', '9', 'Z'
    };
    static const uint8_t emptyNameDer[] = {0x30, 0x00};
    static const uint8_t extsBodyDer[] = {
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00,
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80,
        0x30, 0x13, 0x06, 0x03, 0x55, 0x1D, 0x25, 0x04, 0x0C, 0x30, 0x0A,
            0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        0x30, 0x1E, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x01, 0x01, 0xFF, 0x04, 0x14,
            0x30, 0x12, 0x82, 0x10, 'm', 't', 'c', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't'
    };
    /* 1-leaf [0, 1) MTCProof: extLen=0, start=0, end=1, proofLen=0, sigsLen=0, cosigs=0 */
    static const uint8_t proof1Leaf[] = {
        0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    uint8_t rawSer[sizeof(uint64_t)];
    BSL_Uint64ToByte(serialNum, rawSer);
    uint32_t firstNonZero = 0;
    while (firstNonZero < (uint32_t)sizeof(uint64_t) - 1u && rawSer[firstNonZero] == 0) {
        firstNonZero++;
    }
    uint8_t serVal[sizeof(uint64_t) + 1u];
    uint32_t serValLen = 0;
    if ((rawSer[firstNonZero] & 0x80u) != 0) {
        serVal[serValLen++] = 0x00u;
    }
    uint32_t serMagLen = (uint32_t)sizeof(uint64_t) - firstNonZero;
    (void)memcpy(serVal + serValLen, rawSer + firstNonZero, serMagLen);
    serValLen += serMagLen;

    CRYPT_EAL_PkeyCtx *key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDSA);
    BSL_Buffer spki = {0};
    TlsMtcDerBuf serialTlv = {0};
    TlsMtcDerBuf atv = {0}, rdn = {0}, rdnSet = {0}, issuer = {0};
    TlsMtcDerBuf extSeq = {0}, extWrap = {0}, tbsBody = {0}, tbs = {0};
    TlsMtcDerBuf bitStr = {0}, certBody = {0}, certDer = {0};
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_X509_Cert *cert = NULL;
    bool ok = false;

    if (key == NULL || CRYPT_EAL_PkeySetParaById(key, curveId) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeyGen(key) != CRYPT_SUCCESS ||
        CRYPT_EAL_EncodeBuffKey(key, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &spki) != CRYPT_SUCCESS) {
        goto CLEANUP;
    }

    if (!TlsMtcDerAppendTlv(&serialTlv, BSL_ASN1_TAG_INTEGER, serVal, serValLen)) {
        goto CLEANUP;
    }
    if (caId != NULL && caIdLen > 0) {
        if (!TlsMtcDerAppendTlv(&atv, BSL_ASN1_TAG_OBJECT_ID, rdnaOid, sizeof(rdnaOid)) ||
            !TlsMtcDerAppendTlv(&atv, BSL_ASN1_TAG_RALATIVE_ID, caId, caIdLen)) {
            goto CLEANUP;
        }
    } else {
        if (!TlsMtcDerAppendTlv(&atv, BSL_ASN1_TAG_OBJECT_ID, cnOid, sizeof(cnOid)) ||
            !TlsMtcDerAppendTlv(&atv, BSL_ASN1_TAG_UTF8STRING, badIssuerCn, sizeof(badIssuerCn))) {
            goto CLEANUP;
        }
    }

    if (!TlsMtcDerAppendTlv(&rdn, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, atv.data, atv.len) ||
        !TlsMtcDerAppendTlv(&rdnSet, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET, rdn.data, rdn.len) ||
        !TlsMtcDerAppendTlv(&issuer, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, rdnSet.data, rdnSet.len) ||
        !TlsMtcDerAppendTlv(&extSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
            extsBodyDer, sizeof(extsBodyDer)) ||
        !TlsMtcDerAppendTlv(&extWrap, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u,
            extSeq.data, extSeq.len)) {
        goto CLEANUP;
    }

    if (!TlsMtcDerAppendRaw(&tbsBody, v3Der, sizeof(v3Der)) ||
        !TlsMtcDerAppendRaw(&tbsBody, serialTlv.data, serialTlv.len) ||
        !TlsMtcDerAppendRaw(&tbsBody, mtcAlgDer, sizeof(mtcAlgDer)) ||
        !TlsMtcDerAppendRaw(&tbsBody, issuer.data, issuer.len) ||
        !TlsMtcDerAppendRaw(&tbsBody, validityDer, sizeof(validityDer)) ||
        !TlsMtcDerAppendRaw(&tbsBody, emptyNameDer, sizeof(emptyNameDer)) ||
        !TlsMtcDerAppendRaw(&tbsBody, spki.data, spki.dataLen) ||
        !TlsMtcDerAppendRaw(&tbsBody, extWrap.data, extWrap.len) ||
        !TlsMtcDerAppendTlv(&tbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, tbsBody.data, tbsBody.len)) {
        goto CLEANUP;
    }

    uint8_t zeroUnused = 0;
    if (!TlsMtcDerAppendRaw(&bitStr, &zeroUnused, 1u) ||
        !TlsMtcDerAppendRaw(&bitStr, proof1Leaf, sizeof(proof1Leaf)) ||
        !TlsMtcDerAppendRaw(&certBody, tbs.data, tbs.len) ||
        !TlsMtcDerAppendRaw(&certBody, mtcAlgDer, sizeof(mtcAlgDer)) ||
        !TlsMtcDerAppendTlv(&certBody, BSL_ASN1_TAG_BITSTRING, bitStr.data, bitStr.len) ||
        !TlsMtcDerAppendTlv(&certDer, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
            certBody.data, certBody.len)) {
        goto CLEANUP;
    }

    if (rootHashOut != NULL && rootHashLenOut != NULL) {
        const uint8_t *spkiAlgTlv = NULL;
        uint32_t spkiAlgTlvLen = 0;
        if (!TlsMtcExtractFirstChildTlv(spki.data, spki.dataLen, &spkiAlgTlv, &spkiAlgTlvLen)) {
            goto CLEANUP;
        }
        uint8_t spkiHash[64];
        uint32_t spkiHashLen = sizeof(spkiHash);
        if (CRYPT_EAL_Md(hashAlg, spki.data, spki.dataLen, spkiHash, &spkiHashLen) != CRYPT_SUCCESS) {
            goto CLEANUP;
        }
        uint8_t leafPrefix[] = {0x00, 0x00, 0x00, 0x00, 0x01};
        uint8_t octetHdr[2] = {BSL_ASN1_TAG_OCTETSTRING, (uint8_t)spkiHashLen};
        md = CRYPT_EAL_MdNewCtx(hashAlg);
        if (md == NULL || CRYPT_EAL_MdInit(md) != CRYPT_SUCCESS ||
            CRYPT_EAL_MdUpdate(md, leafPrefix, sizeof(leafPrefix)) != CRYPT_SUCCESS ||
            CRYPT_EAL_MdUpdate(md, v3Der, sizeof(v3Der)) != CRYPT_SUCCESS ||
            CRYPT_EAL_MdUpdate(md, issuer.data, issuer.len) != CRYPT_SUCCESS ||
            CRYPT_EAL_MdUpdate(md, validityDer, sizeof(validityDer)) != CRYPT_SUCCESS ||
            CRYPT_EAL_MdUpdate(md, emptyNameDer, sizeof(emptyNameDer)) != CRYPT_SUCCESS ||
            CRYPT_EAL_MdUpdate(md, spkiAlgTlv, spkiAlgTlvLen) != CRYPT_SUCCESS ||
            CRYPT_EAL_MdUpdate(md, octetHdr, sizeof(octetHdr)) != CRYPT_SUCCESS ||
            CRYPT_EAL_MdUpdate(md, spkiHash, spkiHashLen) != CRYPT_SUCCESS ||
            CRYPT_EAL_MdUpdate(md, extWrap.data, extWrap.len) != CRYPT_SUCCESS ||
            CRYPT_EAL_MdFinal(md, rootHashOut, rootHashLenOut) != CRYPT_SUCCESS) {
            goto CLEANUP;
        }
    }

    BSL_Buffer enc = {certDer.data, certDer.len};
    if (HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &enc, &cert) != HITLS_PKI_SUCCESS) {
        goto CLEANUP;
    }
    *certOut = cert;
    *keyOut = key;
    cert = NULL;
    key = NULL;
    ok = true;

CLEANUP:
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_MdFreeCtx(md);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_SAL_FREE(spki.data);
    TlsMtcDerFree(&serialTlv);
    TlsMtcDerFree(&atv);
    TlsMtcDerFree(&rdn);
    TlsMtcDerFree(&rdnSet);
    TlsMtcDerFree(&issuer);
    TlsMtcDerFree(&extSeq);
    TlsMtcDerFree(&extWrap);
    TlsMtcDerFree(&tbsBody);
    TlsMtcDerFree(&tbs);
    TlsMtcDerFree(&bitStr);
    TlsMtcDerFree(&certBody);
    TlsMtcDerFree(&certDer);
    return ok;
}

/* Build a cryptographically verifiable 1-leaf [0, 1) landmark MTC cert with serial = (1 << 48) | 0. */
static bool BuildVerifiableLandmarkMtcCert(CRYPT_PKEY_ParaId curveId, CRYPT_MD_AlgId hashAlg,
    const uint8_t *caId, uint32_t caIdLen,
    HITLS_X509_Cert **certOut, CRYPT_EAL_PkeyCtx **keyOut,
    uint8_t *rootHashOut, uint32_t *rootHashLenOut)
{
    return BuildVerifiableLandmarkMtcCertEx(curveId, hashAlg, (UINT64_C(1) << 48),
        caId, caIdLen, certOut, keyOut, rootHashOut, rootHashLenOut);
}
#endif /* HITLS_TLS_MTC */

/** @
* @test     UT_TLS13_MTC_RESUME_MODE_TC001
* @precon   TLS 1.3 MTC and session tickets are enabled.
* @title    Resumed TLS 1.3 sessions preserve the original MTC certificate mode and honor pre-handshake gating.
*
* @brief    1. Serialize and deserialize standalone and landmark MTC sessions.
*           2. Verify HITLS_GetMtcNegotiatedInfo returns {false, false} before handshake completes.
*           3. Verify server resumed context preserves (useMtc, useLandmark) and client always reports useLandmark=false.
* @expect   Negotiated MTC info matches pre-handshake, server, and client semantics.
@ */
/* BEGIN_CASE */
void UT_TLS13_MTC_RESUME_MODE_TC001(void)
{
#ifndef HITLS_TLS_MTC
    SKIP_TEST();
#else
    HITLS_Config *config = NULL;
    HITLS_Ctx *ctx = NULL;
    HITLS_Session *session = NULL;
    HITLS_Session *decoded = NULL;
    uint8_t *encoded = NULL;
    bool useMtc = true;
    bool useLandmark = true;

    FRAME_Init();
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(NULL, &useMtc, &useLandmark), HITLS_NULL_INPUT);

    /* Round-trip standalone (true, false) and landmark (true, true) session tickets. */
    for (int mode = 0; mode < 2; mode++) {
        bool expectLm = (mode == 1);
        session = HITLS_SESS_New();
        ASSERT_TRUE(session != NULL);
        ASSERT_EQ(HITLS_SESS_SetProtocolVersion(session, HITLS_VERSION_TLS13), HITLS_SUCCESS);
        session->mtcMode = expectLm ? SESS_MTC_MODE_LANDMARK : SESS_MTC_MODE_STANDALONE;

        uint32_t encodedLen = SESS_GetTotalEncodeSize(session);
        ASSERT_TRUE(encodedLen > 0);
        encoded = BSL_SAL_Malloc(encodedLen);
        ASSERT_TRUE(encoded != NULL);
        uint32_t usedLen = 0;
        ASSERT_EQ(SESS_Encode(session, encoded, encodedLen, &usedLen), HITLS_SUCCESS);
        ASSERT_EQ(usedLen, encodedLen);

        decoded = HITLS_SESS_New();
        ASSERT_TRUE(decoded != NULL);
        ASSERT_EQ(SESS_Decode(decoded, encoded, encodedLen), HITLS_SUCCESS);

        config = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(config != NULL);
        ctx = HITLS_New(config);
        ASSERT_TRUE(ctx != NULL);
        ASSERT_EQ(HITLS_SetSession(ctx, decoded), HITLS_SUCCESS);
        ctx->negotiatedInfo.isResume = true;

        /* Pre-handshake (CM_STATE_IDLE): MUST report {false, false}. */
        useMtc = true;
        useLandmark = true;
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, false);
        ASSERT_EQ(useLandmark, false);

        /* Non-TLS 1.3 versions MUST report {false, false} even when transporting/resumed. */
        ctx->isClient = false;
        ctx->state = CM_STATE_TRANSPORTING;
        const uint16_t nonTls13Vers[] = {0u, HITLS_VERSION_TLS12, HITLS_VERSION_DTLS13};
        for (uint32_t v = 0; v < sizeof(nonTls13Vers) / sizeof(nonTls13Vers[0]); v++) {
            ctx->negotiatedInfo.version = nonTls13Vers[v];
            useMtc = true;
            useLandmark = true;
            ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, &useLandmark), HITLS_SUCCESS);
            ASSERT_EQ(useMtc, false);
            ASSERT_EQ(useLandmark, false);
        }

        /* Server post-handshake (TLS 1.3): preserves (true, expectLm). */
        ctx->negotiatedInfo.version = HITLS_VERSION_TLS13;
        ctx->isClient = false;
        ctx->state = CM_STATE_TRANSPORTING;
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, true);
        ASSERT_EQ(useLandmark, expectLm);

        /* Client post-handshake (TLS 1.3): useLandmark is ALWAYS false. */
        ctx->isClient = true;
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, true);
        ASSERT_EQ(useLandmark, false);

        /* Optional NULL useLandmark succeeds; NULL useMtc is rejected with HITLS_NULL_INPUT. */
        useMtc = false;
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, NULL), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, true);
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(ctx, NULL, &useLandmark), HITLS_NULL_INPUT);

        BSL_SAL_FREE(encoded);
        HITLS_SESS_Free(decoded);
        decoded = NULL;
        HITLS_SESS_Free(session);
        session = NULL;
        HITLS_Free(ctx);
        ctx = NULL;
        HITLS_CFG_FreeConfig(config);
        config = NULL;
    }

EXIT:
    BSL_SAL_FREE(encoded);
    HITLS_SESS_Free(decoded);
    HITLS_SESS_Free(session);
    HITLS_Free(ctx);
    HITLS_CFG_FreeConfig(config);
#endif
}
/* END_CASE */

/** @
* @test     SDV_TLS13_MTC_REQUESTED_ANCHORS_API_TC001
* @precon   TLS 1.3 MTC is enabled.
* @title    Validate HITLS_CFG_SetRequestedTrustAnchorIds and HITLS_SetRequestedTrustAnchorIds 3-state, D3 & C09 checks.
*
* @brief    1. Exercise HITLS_CFG_SetMtcSupport / GetMtcSupport and 3-state clear/empty/non-empty list APIs.
*           2. Enforce D3 1..32-byte entry length cap (accept 1B/32B, reject 0B/33B/40B/255B) and canonical OIDs.
*           3. Verify old configuration is preserved unchanged on any invalid set.
*           4. Verify the 65529B inner list limit and ClientHello pack capacity without truncation/wrap.
* @expect   Valid calls succeed; invalid inputs return HITLS_NULL_INPUT / HITLS_INVALID_INPUT leaving prior config
*           intact; over-capacity ClientHello packing fails cleanly without truncation or uint16 wrap.
@ */
/* BEGIN_CASE */
void SDV_TLS13_MTC_REQUESTED_ANCHORS_API_TC001(void)
{
#ifndef HITLS_TLS_MTC
    SKIP_TEST();
#else
    HITLS_Config *cfg = NULL;
    HITLS_Ctx *ctx = NULL;
    FRAME_LinkObj *clientLink = NULL;
    uint8_t *maxList = NULL;
    uint8_t *bigPackBuf = NULL;
    bool enabled = false;

    FRAME_Init();
    cfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(cfg != NULL);
    ctx = HITLS_New(cfg);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(HITLS_CFG_GetMtcSupport(cfg, &enabled), HITLS_SUCCESS);
    ASSERT_EQ(enabled, false);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_GetMtcSupport(cfg, &enabled), HITLS_SUCCESS);
    ASSERT_EQ(enabled, true);

    static const uint8_t validMin1[] = {0x01, 0x01};
    static const uint8_t validOne[] = {0x06, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
    static const uint8_t validTwo[] = {
        0x06, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03,
        0x09, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2a
    };
    static const uint8_t emptySentinel[1] = {0};
    static const uint8_t zeroLenEntry[] = {0x00};
    static const uint8_t truncatedEntry[] = {0x05, 0x01, 0x02};
    static const uint8_t nonCanonLead80[] = {0x02, 0x80, 0x01};
    static const uint8_t unterminatedOid[] = {0x02, 0x01, 0x81};

    /* State 1 (clear), State 2 (empty-list query), State 3 (valid 1B/32B/multi-entry) on cfg & ctx */
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, NULL, 0), HITLS_SUCCESS);
    ASSERT_EQ(cfg->hasRequestedTrustAnchors, false);
    ASSERT_TRUE(cfg->requestedTrustAnchorIds == NULL && cfg->requestedTrustAnchorIdsLen == 0u);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, emptySentinel, 0), HITLS_SUCCESS);
    ASSERT_EQ(cfg->hasRequestedTrustAnchors, true);
    ASSERT_TRUE(cfg->requestedTrustAnchorIds == NULL && cfg->requestedTrustAnchorIdsLen == 0u);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, validMin1, sizeof(validMin1)), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, NULL, 0), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, emptySentinel, 0), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, validMin1, sizeof(validMin1)), HITLS_SUCCESS);

    /* D3 (C09): exact 32-byte canonical relative-OID entry MUST succeed */
    uint8_t max32[1u + 32u];
    max32[0] = 32u;
    (void)memset(max32 + 1u, 0x01u, 32u);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, max32, sizeof(max32)), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, max32, sizeof(max32)), HITLS_SUCCESS);

    /* Install baseline valid lists to verify old-config preservation across all invalid calls */
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, validTwo, sizeof(validTwo)), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, validOne, sizeof(validOne)), HITLS_SUCCESS);

    /* D3 (C09): entries > 32 bytes (33B, 40B, 255B) MUST be rejected with HITLS_INVALID_INPUT */
    uint8_t over33[1u + 33u];
    over33[0] = 33u;
    (void)memset(over33 + 1u, 0x01u, 33u);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, over33, sizeof(over33)), HITLS_INVALID_INPUT);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, over33, sizeof(over33)), HITLS_INVALID_INPUT);

    uint8_t long40[1u + 40u];
    long40[0] = 40u;
    (void)memset(long40 + 1u, 0x01u, 40u);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, long40, sizeof(long40)), HITLS_INVALID_INPUT);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, long40, sizeof(long40)), HITLS_INVALID_INPUT);

    uint8_t max255[1u + 255u];
    max255[0] = 255u;
    (void)memset(max255 + 1u, 0x02u, 255u);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, max255, sizeof(max255)), HITLS_INVALID_INPUT);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, max255, sizeof(max255)), HITLS_INVALID_INPUT);

    /* Reject NULL/invalid arguments and malformed wire framing / non-canonical OIDs (C09) */
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(NULL, validOne, sizeof(validOne)), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(NULL, validOne, sizeof(validOne)), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, NULL, 4u), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, NULL, 4u), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, zeroLenEntry, sizeof(zeroLenEntry)), HITLS_INVALID_INPUT);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, truncatedEntry, sizeof(truncatedEntry)), HITLS_INVALID_INPUT);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, nonCanonLead80, sizeof(nonCanonLead80)), HITLS_INVALID_INPUT);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, unterminatedOid, sizeof(unterminatedOid)), HITLS_INVALID_INPUT);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, zeroLenEntry, sizeof(zeroLenEntry)), HITLS_INVALID_INPUT);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, nonCanonLead80, sizeof(nonCanonLead80)), HITLS_INVALID_INPUT);

    /* Old config MUST remain completely unchanged after invalid calls */
    ASSERT_EQ(cfg->hasRequestedTrustAnchors, true);
    ASSERT_EQ(cfg->requestedTrustAnchorIdsLen, (uint32_t)sizeof(validTwo));
    ASSERT_TRUE(cfg->requestedTrustAnchorIds != NULL);
    ASSERT_EQ(memcmp(cfg->requestedTrustAnchorIds, validTwo, sizeof(validTwo)), 0);
    ASSERT_EQ(ctx->config.tlsConfig.hasRequestedTrustAnchors, true);
    ASSERT_EQ(ctx->config.tlsConfig.requestedTrustAnchorIdsLen, (uint32_t)sizeof(validOne));
    ASSERT_TRUE(ctx->config.tlsConfig.requestedTrustAnchorIds != NULL);
    ASSERT_EQ(memcmp(ctx->config.tlsConfig.requestedTrustAnchorIds, validOne, sizeof(validOne)), 0);

    const uint32_t maxListLen = 65529u;
    maxList = (uint8_t *)BSL_SAL_Malloc(maxListLen + 1u);
    ASSERT_TRUE(maxList != NULL);
    (void)memset(maxList, 1, maxListLen + 1u);
    maxList[0] = 2u;
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, maxList, maxListLen), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, maxList, maxListLen), HITLS_SUCCESS);

    maxList[0] = 1u;
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, maxList, maxListLen + 1u), HITLS_INVALID_INPUT);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, maxList, maxListLen + 1u), HITLS_INVALID_INPUT);
    ASSERT_EQ(cfg->requestedTrustAnchorIdsLen, maxListLen);
    ASSERT_EQ(ctx->config.tlsConfig.requestedTrustAnchorIdsLen, maxListLen);
    ASSERT_EQ(cfg->requestedTrustAnchorIds[0], 2u);
    ASSERT_EQ(ctx->config.tlsConfig.requestedTrustAnchorIds[0], 2u);

    clientLink = FRAME_CreateLinkBase(cfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(clientLink != NULL);
    ASSERT_EQ(HITLS_Connect(clientLink->ssl), HITLS_PACK_NOT_ENOUGH_BUF_LENGTH);

    /* With a 70000B packet buffer bypassing HITLS_HS_BUFFER_SIZE_LIMIT, PackExtensionEnd MUST still reject
     * uint16 extensions length overflow (> 65535) cleanly with HITLS_INTERNAL_EXCEPTION. */
    ASSERT_TRUE(clientLink->ssl->hsCtx != NULL);
    uint32_t bigBufLen = 70000u;
    uint32_t bigOffset = 0u;
    bigPackBuf = (uint8_t *)BSL_SAL_Malloc(bigBufLen);
    ASSERT_TRUE(bigPackBuf != NULL);
    PackPacket bigPkt = {&bigPackBuf, &bigBufLen, &bigOffset};
    ASSERT_EQ(PackClientExtension(clientLink->ssl, &bigPkt), HITLS_INTERNAL_EXCEPTION);

    /* Control: short valid list packs exact [0xCA34, u16(2+len), u16(len), list] wire framing */
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(clientLink->ssl, validOne, sizeof(validOne)), HITLS_SUCCESS);
    bigOffset = 0u;
    ASSERT_EQ(PackClientExtension(clientLink->ssl, &bigPkt), HITLS_SUCCESS);
    ASSERT_TRUE(bigOffset >= 2u);
    uint16_t totalExtLen = BSL_ByteToUint16(bigPackBuf);
    ASSERT_EQ(bigOffset, (uint32_t)totalExtLen + 2u);
    bool foundTa = false;
    uint32_t pos = 2u;
    while (pos + 4u <= bigOffset) {
        uint16_t extType = BSL_ByteToUint16(&bigPackBuf[pos]);
        uint16_t extLen = BSL_ByteToUint16(&bigPackBuf[pos + 2u]);
        pos += 4u;
        ASSERT_TRUE(pos + extLen <= bigOffset);
        if (extType == HS_EX_TYPE_TRUST_ANCHORS) {
            ASSERT_EQ(extLen, (uint16_t)(2u + sizeof(validOne)));
            ASSERT_EQ(BSL_ByteToUint16(&bigPackBuf[pos]), (uint16_t)sizeof(validOne));
            ASSERT_EQ(memcmp(&bigPackBuf[pos + 2u], validOne, sizeof(validOne)), 0);
            foundTa = true;
        }
        pos += extLen;
    }
    ASSERT_EQ(pos, bigOffset);
    ASSERT_EQ(foundTa, true);

    /* Peer trust anchors before handshake: NULL, 0 */
    const uint8_t *peerIds = (const uint8_t *)1;
    uint32_t peerIdsLen = 99u;
    ASSERT_EQ(HITLS_GetPeerTrustAnchorIds(ctx, &peerIds, &peerIdsLen), HITLS_SUCCESS);
    ASSERT_TRUE(peerIds == NULL && peerIdsLen == 0);
    ASSERT_EQ(HITLS_GetPeerTrustAnchorIds(NULL, &peerIds, &peerIdsLen), HITLS_NULL_INPUT);

EXIT:
    BSL_SAL_FREE(bigPackBuf);
    FRAME_FreeLink(clientLink);
    BSL_SAL_FREE(maxList);
    HITLS_Free(ctx);
    HITLS_CFG_FreeConfig(cfg);
#endif
}
/* END_CASE */

/** @
* @test     SDV_TLS13_MTC_CERT_COEXIST_AND_VALIDATION_TC001
* @precon   TLS 1.3 MTC and P-256 are enabled.
* @title    Verify three-way coexistence (X.509 + standalone + landmark) and atomic cert+key+properties validation.
*
* @brief    1. Load X.509, standalone MTC, and landmark MTC (all P-256) on one HITLS_Config.
*           2. Verify invalid cert/key/mode/logNumber/pattern calls fail atomically without corrupting valid slots.
*           3. Verify ownership of cert/key is NOT taken when isClone=false fails.
* @expect   All invalid registrations fail with expected error codes and previously loaded slots remain usable.
@ */
/* BEGIN_CASE */
void SDV_TLS13_MTC_CERT_COEXIST_AND_VALIDATION_TC001(void)
{
#ifndef HITLS_TLS_MTC
    SKIP_TEST();
#else
    HITLS_Config *sCfg = NULL;
    HITLS_Config *cCfg = NULL;
    HITLS_Config *tmpCfg = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_X509_Cert *x509Cert = NULL;
    HITLS_X509_Cert *lmCert = NULL;
    HITLS_X509_Cert *tmpCert = NULL;
    CRYPT_EAL_PkeyCtx *x509Key = NULL;
    CRYPT_EAL_PkeyCtx *mtcKey = NULL;
    CRYPT_EAL_PkeyCtx *tmpKey = NULL;

    FRAME_Init();
    sCfg = HITLS_CFG_NewTLS13Config();
    cCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL && cCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, true), HITLS_SUCCESS);

    /* Three-way coexistence on the same ECDSA key algorithm (C33) */
    ASSERT_EQ(HITLS_CFG_LoadCertFile(sCfg, MTC_TEST_CERT_DIR "x509.crt", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadKeyFile(sCfg, MTC_TEST_CERT_DIR "x509.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyFile(sCfg, HITLS_MTC_CERT_MODE_STANDALONE,
        MTC_TEST_CERT_DIR "standalone_mtc.pem", TLS_PARSE_FORMAT_PEM,
        MTC_TEST_CERT_DIR "mtc_server.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyFile(sCfg, HITLS_MTC_CERT_MODE_LANDMARK,
        MTC_TEST_CERT_DIR "landmark_mtc.pem", TLS_PARSE_FORMAT_PEM,
        MTC_TEST_CERT_DIR "mtc_server.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, MTC_TEST_CERT_DIR "x509.crt", &x509Cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, MTC_TEST_CERT_DIR "landmark_mtc.pem", &lmCert),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_PEM, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        MTC_TEST_CERT_DIR "x509.key", NULL, 0, &x509Key), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_PEM, CRYPT_PRIKEY_ECC,
        MTC_TEST_CERT_DIR "mtc_server.key", NULL, 0, &mtcKey), CRYPT_SUCCESS);

    /* 1. Non-MTC cert rejected */
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, x509Cert, x509Key, NULL, 0, false),
        HITLS_MTC_ERR_NOT_MTC_CERT);

    /* 2. Mismatched private key rejected (C27: caller still owns lmCert & x509Key) */
    ASSERT_NE(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, x509Key, NULL, 0, false),
        HITLS_SUCCESS);

    /* 3. Wrong mode: standalone CA ID properties passed with LANDMARK mode -> PROPS_ID_MISMATCH */
    static const uint8_t caId[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
    uint8_t propBuf[128];
    uint32_t propLen = TlsMtcBuildPropsBlob(caId, sizeof(caId), NULL, 0, propBuf, sizeof(propBuf));
    ASSERT_TRUE(propLen > 0);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey, propBuf, propLen, false),
        HITLS_MTC_ERR_PROPS_ID_MISMATCH);

    /* 4. Wrong logNumber in landmark anchor ID (cert serial log=1, props say log=2) -> PROPS_ID_MISMATCH (C10) */
    static const uint8_t wrongLogAnchor[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x01, 0x02, 0x2a};
    propLen = TlsMtcBuildPropsBlob(wrongLogAnchor, sizeof(wrongLogAnchor), NULL, 0, propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey, propBuf, propLen, false),
        HITLS_MTC_ERR_PROPS_ID_MISMATCH);

    /* 5. Wrong logNumber in landmark group pattern (anchor log=1, pattern pins log=2) -> PROPS_ID_MISMATCH (C10) */
    static const uint8_t rightLogAnchor[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x01, 0x01, 0x2a};
    static const uint8_t wrongLogPat[] = {
        0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e,
        0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x02, 0x02, 0x02, 0x02, 0x2a, 0x80
    };
    propLen = TlsMtcBuildPropsBlob(rightLogAnchor, sizeof(rightLogAnchor), wrongLogPat, sizeof(wrongLogPat),
        propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey, propBuf, propLen, false),
        HITLS_MTC_ERR_PROPS_ID_MISMATCH);

    /* 6. Malformed pattern (min=5 > max=2) -> PROPS_RANGE (C22/C23 mid-parse cleanup after anchorId alloc) */
    static const uint8_t badRangePat[] = {0x05, 0x02};
    propLen = TlsMtcBuildPropsBlob(rightLogAnchor, sizeof(rightLogAnchor), badRangePat, sizeof(badRangePat),
        propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey, propBuf, propLen, false),
        HITLS_MTC_ERR_PROPS_RANGE);

    /* 7. Wrong CA ID in standalone/landmark, landmark ID in standalone, and landmark == 0 (C10) */
    static const uint8_t otherCaId[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x04};
    static const uint8_t otherCaLmAnchor[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x04, 0x01, 0x01, 0x2a};
    static const uint8_t zeroLmAnchor[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x01, 0x01, 0x00};
    propLen = TlsMtcBuildPropsBlob(otherCaId, sizeof(otherCaId), NULL, 0, propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, lmCert, mtcKey,
        propBuf, propLen, false), HITLS_MTC_ERR_PROPS_ID_MISMATCH);
    propLen = TlsMtcBuildPropsBlob(rightLogAnchor, sizeof(rightLogAnchor), NULL, 0, propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, lmCert, mtcKey,
        propBuf, propLen, false), HITLS_MTC_ERR_PROPS_ID_MISMATCH);
    propLen = TlsMtcBuildPropsBlob(otherCaLmAnchor, sizeof(otherCaLmAnchor), NULL, 0, propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey,
        propBuf, propLen, false), HITLS_MTC_ERR_PROPS_ID_MISMATCH);
    propLen = TlsMtcBuildPropsBlob(zeroLmAnchor, sizeof(zeroLmAnchor), NULL, 0, propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey,
        propBuf, propLen, false), HITLS_MTC_ERR_PROPS_ID_MISMATCH);

    /* 8. Landmark pattern log-ownership edge cases: unbounded log, multi-log, marker-1 wrong log,
     * multi-marker/multi-log, unbounded marker, and bare CA pattern MUST all be rejected (C10). */
    static const uint8_t unboundedLogPat[] = {
        0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e,
        0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x02, 0x02, 0x00, 0x80, 0x00, 0x80
    };
    static const uint8_t multiLogPat[] = {
        0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e,
        0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x02, 0x02, 0x01, 0x02, 0x2a, 0x80
    };
    static const uint8_t marker1WrongLogPat[] = {
        0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e,
        0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x01, 0x01, 0x02, 0x02, 0x2a, 0x2a
    };
    static const uint8_t multiMarkerMultiLogPat[] = {
        0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e,
        0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x01, 0x02, 0x01, 0x02, 0x2a, 0x80
    };
    static const uint8_t unboundedMarkerPat[] = {
        0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e,
        0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x00, 0x80, 0x00, 0x80, 0x00, 0x80
    };
    static const uint8_t bareCaPat[] = {
        0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e,
        0x03, 0x03, 0x01, 0x01, 0x03, 0x03
    };
    const struct {
        const uint8_t *pat;
        uint32_t len;
    } badLmPats[] = {
        {unboundedLogPat, sizeof(unboundedLogPat)},
        {multiLogPat, sizeof(multiLogPat)},
        {marker1WrongLogPat, sizeof(marker1WrongLogPat)},
        {multiMarkerMultiLogPat, sizeof(multiMarkerMultiLogPat)},
        {unboundedMarkerPat, sizeof(unboundedMarkerPat)},
        {bareCaPat, sizeof(bareCaPat)},
    };
    for (uint32_t i = 0; i < sizeof(badLmPats) / sizeof(badLmPats[0]); i++) {
        propLen = TlsMtcBuildPropsBlob(rightLogAnchor, sizeof(rightLogAnchor),
            badLmPats[i].pat, badLmPats[i].len, propBuf, sizeof(propBuf));
        ASSERT_TRUE(propLen > 0);
        ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey,
            propBuf, propLen, false), HITLS_MTC_ERR_PROPS_ID_MISMATCH);
    }

    /* 9. Cert with logNumber == 0 (serial = 1) rejected with HITLS_MTC_ERR_LOG_NUMBER_ZERO (C10) */
    ASSERT_TRUE(BuildVerifiableLandmarkMtcCertEx(CRYPT_ECC_NISTP256, CRYPT_MD_SHA256,
        1u, caId, sizeof(caId), &tmpCert, &tmpKey, NULL, NULL));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, tmpCert, tmpKey,
        NULL, 0, false), HITLS_MTC_ERR_LOG_NUMBER_ZERO);
    propLen = TlsMtcBuildPropsBlob(rightLogAnchor, sizeof(rightLogAnchor), NULL, 0, propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, tmpCert, tmpKey,
        propBuf, propLen, false), HITLS_MTC_ERR_LOG_NUMBER_ZERO);
    HITLS_X509_CertFree(tmpCert);
    tmpCert = NULL;
    CRYPT_EAL_PkeyFreeCtx(tmpKey);
    tmpKey = NULL;

    /* 10. MTC cert with non-trustAnchorID issuer DN rejected with HITLS_MTC_ERR_PROPS_ID_MISMATCH */
    ASSERT_TRUE(BuildVerifiableLandmarkMtcCertEx(CRYPT_ECC_NISTP256, CRYPT_MD_SHA256,
        (UINT64_C(1) << 48), NULL, 0, &tmpCert, &tmpKey, NULL, NULL));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, tmpCert, tmpKey,
        NULL, 0, false), HITLS_MTC_ERR_PROPS_ID_MISMATCH);
    HITLS_X509_CertFree(tmpCert);
    tmpCert = NULL;
    CRYPT_EAL_PkeyFreeCtx(tmpKey);
    tmpKey = NULL;

    /* 11. Valid high-bit logNumbers (0x0080=128 and 0x8000=32768 whose DER leading 0x00 is stripped
     * by BSL_ASN1_DecodeInteger), allowed landmark patterns, and C22 mid-parse-fail + slot reuse. */
    tmpCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(tmpCfg != NULL);
    static const uint8_t marker1RightLogPat[] = {
        0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e,
        0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x01, 0x01, 0x01, 0x01, 0x2a, 0x2a
    };
    static const uint8_t extGroupPat[] = {0x09, 0x09, 0x01, 0x80};
    propLen = TlsMtcBuildPropsBlob(rightLogAnchor, sizeof(rightLogAnchor),
        marker1RightLogPat, sizeof(marker1RightLogPat), propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(tmpCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey,
        propBuf, propLen, true), HITLS_SUCCESS);
    propLen = TlsMtcBuildPropsBlob(rightLogAnchor, sizeof(rightLogAnchor),
        extGroupPat, sizeof(extGroupPat), propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(tmpCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey,
        propBuf, propLen, true), HITLS_SUCCESS);

    /* logNumber = 0x0080 (128 -> base-128 {0x81, 0x00}; 7B stripped serial starting with 0x80) */
    static const uint8_t log128Anchor[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x01, 0x81, 0x00, 0x05};
    static const uint8_t log128Pat[] = {
        0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e,
        0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x02, 0x02, 0x81, 0x00, 0x81, 0x00, 0x05, 0x80
    };
    ASSERT_TRUE(BuildVerifiableLandmarkMtcCertEx(CRYPT_ECC_NISTP256, CRYPT_MD_SHA256,
        (UINT64_C(0x0080) << 48), caId, sizeof(caId), &tmpCert, &tmpKey, NULL, NULL));
    propLen = TlsMtcBuildPropsBlob(rightLogAnchor, sizeof(rightLogAnchor), NULL, 0, propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(tmpCfg, HITLS_MTC_CERT_MODE_LANDMARK, tmpCert, tmpKey,
        propBuf, propLen, false), HITLS_MTC_ERR_PROPS_ID_MISMATCH);
    propLen = TlsMtcBuildPropsBlob(log128Anchor, sizeof(log128Anchor), log128Pat, sizeof(log128Pat),
        propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(tmpCfg, HITLS_MTC_CERT_MODE_LANDMARK, tmpCert, tmpKey,
        propBuf, propLen, true), HITLS_SUCCESS);
    HITLS_X509_CertFree(tmpCert);
    tmpCert = NULL;
    CRYPT_EAL_PkeyFreeCtx(tmpKey);
    tmpKey = NULL;

    /* logNumber = 0x8000 (32768 -> base-128 {0x82, 0x80, 0x00}; 8B stripped serial starting with 0x80) */
    static const uint8_t log32768Anchor[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x01, 0x82, 0x80, 0x00, 0x07};
    static const uint8_t log32768Pat[] = {
        0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e,
        0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x02, 0x02, 0x82, 0x80, 0x00, 0x82, 0x80, 0x00, 0x07, 0x80
    };
    ASSERT_TRUE(BuildVerifiableLandmarkMtcCertEx(CRYPT_ECC_NISTP256, CRYPT_MD_SHA256,
        (UINT64_C(0x8000) << 48), caId, sizeof(caId), &tmpCert, &tmpKey, NULL, NULL));
    propLen = TlsMtcBuildPropsBlob(log128Anchor, sizeof(log128Anchor), NULL, 0, propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(tmpCfg, HITLS_MTC_CERT_MODE_LANDMARK, tmpCert, tmpKey,
        propBuf, propLen, false), HITLS_MTC_ERR_PROPS_ID_MISMATCH);
    /* Mid-parse failure (valid type 0 anchorId + bad type 1 pattern) followed by valid slot replacement (C22) */
    propLen = TlsMtcBuildPropsBlob(log32768Anchor, sizeof(log32768Anchor), badRangePat, sizeof(badRangePat),
        propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(tmpCfg, HITLS_MTC_CERT_MODE_LANDMARK, tmpCert, tmpKey,
        propBuf, propLen, false), HITLS_MTC_ERR_PROPS_RANGE);
    propLen = TlsMtcBuildPropsBlob(log32768Anchor, sizeof(log32768Anchor), log32768Pat, sizeof(log32768Pat),
        propBuf, sizeof(propBuf));
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(tmpCfg, HITLS_MTC_CERT_MODE_LANDMARK, tmpCert, tmpKey,
        propBuf, propLen, false), HITLS_SUCCESS);
    tmpCert = NULL;
    tmpKey = NULL;
    HITLS_CFG_FreeConfig(tmpCfg);
    tmpCfg = NULL;

    /* Prior valid slots on sCfg MUST remain intact: both landmark and standalone handshakes succeed cleanly */
    static const uint8_t lmReq[] = {0x09, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2a};
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, lmReq, sizeof(lmReq)), HITLS_SUCCESS);
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

    bool useMtc = false;
    bool useLandmark = false;
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, true);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    static const uint8_t saReq[] = {0x06, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, saReq, sizeof(saReq)), HITLS_SUCCESS);
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, false);

EXIT:
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_X509_CertFree(tmpCert);
    HITLS_X509_CertFree(x509Cert);
    HITLS_X509_CertFree(lmCert);
    CRYPT_EAL_PkeyFreeCtx(tmpKey);
    CRYPT_EAL_PkeyFreeCtx(x509Key);
    CRYPT_EAL_PkeyFreeCtx(mtcKey);
    HITLS_CFG_FreeConfig(tmpCfg);
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(sCfg);
#endif
}
/* END_CASE */

/** @
* @test     SDV_TLS13_MTC_ADAPTIVE_NEGOTIATION_AND_RESUME_TC001
* @precon   TLS 1.3 MTC and session tickets are enabled.
* @title    End-to-end TLS 1.3 adaptive MTC negotiation, resumption, peer trust anchors, and C11 chain isolation.
*
* @brief    1. Configure server with X.509 (+ extra chain cert), standalone MTC, and landmark MTC.
*           2. Verify landmark full + resumed handshake, standalone full + resumed handshake,
*              empty-list query X.509 fallback, and absent-extension X.509 fallback.
*           3. Verify HITLS_GetMtcNegotiatedInfo, HITLS_GetPeerTrustAnchorIds, and C11 leaf-only MTC chain.
* @expect   All modes negotiate, resume, report peer trust anchors, and isolate X.509 extraChain properly.
@ */
/* BEGIN_CASE */
void SDV_TLS13_MTC_ADAPTIVE_NEGOTIATION_AND_RESUME_TC001(void)
{
#ifndef HITLS_TLS_MTC
    SKIP_TEST();
#else
    HITLS_Config *sCfg = NULL;
    HITLS_Config *cCfg = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Session *session = NULL;
    HITLS_CERT_X509 *extraChainCert = NULL;

    FRAME_Init();
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetTicketNums(sCfg, 1), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_CFG_LoadCertFile(sCfg, MTC_TEST_CERT_DIR "x509.crt", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadKeyFile(sCfg, MTC_TEST_CERT_DIR "x509.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    /* Attach an extra X.509 chain cert to verify C11 isolation (sent for X.509, NEVER for MTC). */
    extraChainCert = HITLS_CFG_ParseCert(sCfg, (const uint8_t *)(DEFAULT_CERT_PATH ECDSA_SHA_CHAIN_PATH),
        (uint32_t)strlen(DEFAULT_CERT_PATH ECDSA_SHA_CHAIN_PATH), TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_ASN1);
    ASSERT_TRUE(extraChainCert != NULL);
    ASSERT_EQ(HITLS_CFG_AddChainCert(sCfg, extraChainCert, true), HITLS_SUCCESS);
    SAL_CERT_X509Free(extraChainCert);
    extraChainCert = NULL;

    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyFile(sCfg, HITLS_MTC_CERT_MODE_STANDALONE,
        MTC_TEST_CERT_DIR "standalone_mtc.pem", TLS_PARSE_FORMAT_PEM,
        MTC_TEST_CERT_DIR "mtc_server.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyFile(sCfg, HITLS_MTC_CERT_MODE_LANDMARK,
        MTC_TEST_CERT_DIR "landmark_mtc.pem", TLS_PARSE_FORMAT_PEM,
        MTC_TEST_CERT_DIR "mtc_server.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);

    static const uint8_t lmReq[] = {0x09, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2a};
    static const uint8_t saReq[] = {0x06, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
    static const uint8_t emptySentinel[1] = {0};

    /* Mode 0: landmark (+resume), Mode 1: standalone (+resume), Mode 2: empty-list X.509, Mode 3: no-ext X.509 */
    for (int mode = 0; mode < 4; mode++) {
        cCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(cCfg != NULL);
        ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, true), HITLS_SUCCESS);

        const uint8_t *reqPtr = NULL;
        uint32_t reqLen = 0;
        if (mode == 0) {
            reqPtr = lmReq;
            reqLen = sizeof(lmReq);
            ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqPtr, reqLen), HITLS_SUCCESS);
        } else if (mode == 1) {
            reqPtr = saReq;
            reqLen = sizeof(saReq);
            ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqPtr, reqLen), HITLS_SUCCESS);
        } else if (mode == 2) {
            ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, emptySentinel, 0), HITLS_SUCCESS);
        }

        client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
        server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
        ASSERT_TRUE(client != NULL && server != NULL);

        /* Pre-handshake query must return {false, false} */
        bool useMtc = true;
        bool useLandmark = true;
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(client->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, false);
        ASSERT_EQ(useLandmark, false);

        ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

        bool expectMtc = (mode == 0 || mode == 1);
        bool expectLm = (mode == 0);
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, expectMtc);
        ASSERT_EQ(useLandmark, expectLm);
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(client->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, expectMtc);
        ASSERT_EQ(useLandmark, false);

        /* Peer trust anchors check */
        const uint8_t *cPeerIds = NULL;
        uint32_t cPeerIdsLen = 0;
        const uint8_t *sPeerIds = NULL;
        uint32_t sPeerIdsLen = 0;
        ASSERT_EQ(HITLS_GetPeerTrustAnchorIds(client->ssl, &cPeerIds, &cPeerIdsLen), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_GetPeerTrustAnchorIds(server->ssl, &sPeerIds, &sPeerIdsLen), HITLS_SUCCESS);
        if (mode <= 2) {
            /* Server replies with AvailableTrustAnchorList whenever client sent trust_anchors */
            ASSERT_TRUE(cPeerIds != NULL && cPeerIdsLen > 0);
        } else {
            ASSERT_TRUE(cPeerIds == NULL && cPeerIdsLen == 0);
        }
        if (reqLen > 0) {
            ASSERT_TRUE(sPeerIds != NULL && sPeerIdsLen == reqLen);
            ASSERT_EQ(memcmp(sPeerIds, reqPtr, reqLen), 0);
        } else {
            ASSERT_TRUE(sPeerIds == NULL && sPeerIdsLen == 0);
        }

        /* C11 chain isolation: MTC sends ONLY the leaf cert (count == 1); X.509 includes extraChain (count == 2) */
        HITLS_CERT_Chain *peerChain = HITLS_GetPeerCertChain(client->ssl);
        ASSERT_TRUE(peerChain != NULL);
        ASSERT_EQ(BSL_LIST_COUNT(peerChain), expectMtc ? 1 : 2);

        /* Verify real TLS 1.3 PSK session resumption for both landmark and standalone MTC */
        if (expectMtc) {
            uint8_t dummy[1] = {0};
            uint32_t rLen = 0;
            ASSERT_EQ(HITLS_Read(client->ssl, dummy, sizeof(dummy), &rLen), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
            session = HITLS_GetDupSession(client->ssl);
            ASSERT_TRUE(session != NULL);
            FRAME_FreeLink(client);
            FRAME_FreeLink(server);
            client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
            server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
            ASSERT_TRUE(client != NULL && server != NULL);
            ASSERT_EQ(HITLS_SetSession(client->ssl, session), HITLS_SUCCESS);
            ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

            bool reusedC = false;
            bool reusedS = false;
            ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &reusedC), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_IsSessionReused(server->ssl, &reusedS), HITLS_SUCCESS);
            ASSERT_EQ(reusedC, true);
            ASSERT_EQ(reusedS, true);

            ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
            ASSERT_EQ(useMtc, true);
            ASSERT_EQ(useLandmark, expectLm);
            ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(client->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
            ASSERT_EQ(useMtc, true);
            ASSERT_EQ(useLandmark, false);

            HITLS_SESS_Free(session);
            session = NULL;
        }

        FRAME_FreeLink(client);
        FRAME_FreeLink(server);
        client = NULL;
        server = NULL;
        HITLS_CFG_FreeConfig(cCfg);
        cCfg = NULL;
    }

EXIT:
    SAL_CERT_X509Free(extraChainCert);
    HITLS_SESS_Free(session);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(sCfg);
#endif
}
/* END_CASE */

/** @
* @test     SDV_TLS13_MTC_SECURITY_LEVEL_TC001
* @precon   TLS 1.3 MTC and HITLS_TLS_FEATURE_SECURITY are enabled.
* @title    Verify TLS HITLS_CFG_SetSecurityLevel enforces MTC key and log-hash security bits end-to-end (C07-P9).
*
* @brief    1. Construct real verifiable 1-leaf landmark MTC certs (P-256+SHA-256, P-384+SHA-256, P-384+SHA-384).
*           2. Attach HITLS_MTC_TrustStore via HITLS_CFG_SetMtcTrustStore and immediately free original store.
*           3. Run real verified TLS 1.3 MTC handshakes at security level 3 (128-bit) and level 4 (192-bit).
* @expect   Level 3 accepts SHA-256 MTCs; level 4 rejects P-256/SHA-256 and P-384/SHA-256, but accepts P-384/SHA-384.
@ */
/* BEGIN_CASE */
void SDV_TLS13_MTC_SECURITY_LEVEL_TC001(void)
{
#if !defined(HITLS_TLS_MTC) || !defined(HITLS_TLS_FEATURE_SECURITY)
    SKIP_TEST();
#else
    static const struct {
        CRYPT_PKEY_ParaId curveId;
        CRYPT_MD_AlgId hashAlg;
        int32_t secLevel;
        bool expectPass;
    } kCases[] = {
        {CRYPT_ECC_NISTP256, CRYPT_MD_SHA256, HITLS_SECURITY_LEVEL_THREE, true},
        {CRYPT_ECC_NISTP256, CRYPT_MD_SHA256, HITLS_SECURITY_LEVEL_FOUR, false},
        {CRYPT_ECC_NISTP384, CRYPT_MD_SHA256, HITLS_SECURITY_LEVEL_THREE, true},
        {CRYPT_ECC_NISTP384, CRYPT_MD_SHA256, HITLS_SECURITY_LEVEL_FOUR, false},
        {CRYPT_ECC_NISTP384, CRYPT_MD_SHA384, HITLS_SECURITY_LEVEL_FOUR, true},
    };
    static const uint8_t caId[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
    static const uint8_t lmAnchor[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x01, 0x01, 0x01};
    static const uint8_t lmPat[] = {
        0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e,
        0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x02, 0x02, 0x01, 0x01, 0x01, 0x80
    };
    static const uint8_t clientReq[] = {0x09, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x02, 0x01, 0x01};

    HITLS_Config *sCfg = NULL;
    HITLS_Config *cCfg = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_X509_Cert *cert = NULL;
    CRYPT_EAL_PkeyCtx *key = NULL;
    HITLS_MTC_TrustStore *store = NULL;

    FRAME_Init();

    for (uint32_t i = 0; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
        uint8_t rootHash[64];
        uint32_t rootHashLen = sizeof(rootHash);
        ASSERT_TRUE(BuildVerifiableLandmarkMtcCert(kCases[i].curveId, kCases[i].hashAlg,
            caId, sizeof(caId), &cert, &key, rootHash, &rootHashLen));

        sCfg = HITLS_CFG_NewTLS13Config();
        cCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(sCfg != NULL && cCfg != NULL);
        ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, false), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, clientReq, sizeof(clientReq)), HITLS_SUCCESS);

        uint8_t propBuf[128];
        uint32_t propLen = TlsMtcBuildPropsBlob(lmAnchor, sizeof(lmAnchor), lmPat, sizeof(lmPat),
            propBuf, sizeof(propBuf));
        ASSERT_TRUE(propLen > 0);

        /* Verify server-side load-time key secbits rejection (CheckMtcCertKeySecbits) on P-256 @ level 4;
         * caller retains ownership of cert & key on failure when isClone=false. */
        if (kCases[i].curveId == CRYPT_ECC_NISTP256 && kCases[i].secLevel == HITLS_SECURITY_LEVEL_FOUR) {
            ASSERT_EQ(HITLS_CFG_SetSecurityLevel(sCfg, HITLS_SECURITY_LEVEL_FOUR), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK,
                cert, key, propBuf, propLen, false), HITLS_CERT_ERR_EE_KEY_WITH_INSECURE_SECBITS);
        }

        /* Set server at level 3 when loading P-256 cert so the client's level 4 check is tested over the wire. */
        int32_t serverLevel = (kCases[i].curveId == CRYPT_ECC_NISTP256) ?
            HITLS_SECURITY_LEVEL_THREE : kCases[i].secLevel;
        ASSERT_EQ(HITLS_CFG_SetSecurityLevel(sCfg, serverLevel), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetSecurityLevel(cCfg, kCases[i].secLevel), HITLS_SUCCESS);

        ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK,
            cert, key, propBuf, propLen, false), HITLS_SUCCESS);
        cert = NULL;
        key = NULL;

        store = HITLS_MTC_TrustStoreNew();
        ASSERT_TRUE(store != NULL);
        ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(store, caId, sizeof(caId), kCases[i].hashAlg, NULL, 0, 0),
            HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(store, caId, sizeof(caId), 1u, 0, 1,
            rootHash, rootHashLen), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, store), HITLS_SUCCESS);
        /* Free original store immediately to verify snapshot lifetime (C06/C16). */
        HITLS_MTC_TrustStoreFree(store);
        store = NULL;

        client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
        server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
        ASSERT_TRUE(client != NULL && server != NULL);

        int32_t hsRet = FRAME_CreateConnection(client, server, false, HS_STATE_BUTT);
        HITLS_ERROR verifyRes = HITLS_SUCCESS;
        ASSERT_EQ(HITLS_GetVerifyResult(client->ssl, &verifyRes), HITLS_SUCCESS);
        if (kCases[i].expectPass) {
            ASSERT_EQ(hsRet, HITLS_SUCCESS);
            ASSERT_EQ((int32_t)verifyRes, HITLS_SUCCESS);
            bool useMtc = false;
            bool useLandmark = false;
            ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
            ASSERT_EQ(useMtc, true);
            ASSERT_EQ(useLandmark, true);
            ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(client->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
            ASSERT_EQ(useMtc, true);
            ASSERT_EQ(useLandmark, false);
        } else {
            ASSERT_NE(hsRet, HITLS_SUCCESS);
            if (kCases[i].curveId == CRYPT_ECC_NISTP384 && kCases[i].hashAlg == CRYPT_MD_SHA256) {
                ASSERT_EQ((int32_t)verifyRes, HITLS_X509_ERR_VFY_CHECK_SECBITS);
            }
        }

        FRAME_FreeLink(client);
        FRAME_FreeLink(server);
        client = NULL;
        server = NULL;
        HITLS_CFG_FreeConfig(cCfg);
        cCfg = NULL;
        HITLS_CFG_FreeConfig(sCfg);
        sCfg = NULL;
    }

EXIT:
    HITLS_MTC_TrustStoreFree(store);
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_PkeyFreeCtx(key);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(sCfg);
#endif
}
/* END_CASE */

/** @
* @test     SDV_TLS13_MTC_CONN_CERT_API_TC001
* @precon   TLS 1.3 MTC is enabled and the test certificate and key files are available.
* @title    Verify connection-level HITLS_{LoadMtcCertAndKeyFile,LoadMtcCertAndKeyBuffer,SetMtcCertAndKey} APIs.
*
* @brief    1. Validate NULL ctx handling on all 3 connection-level APIs.
*           2. Start from a server HITLS_Config with only X.509 configured (no MTC certs).
*           3. Dynamically load standalone/landmark MTC certs per connection via File, Buffer, and Set APIs,
*              verify handshake negotiation succeeds, and confirm the base HITLS_Config remains untouched.
* @expect   All 3 connection-level APIs negotiate MTC dynamically without mutating the parent HITLS_Config.
@ */
/* BEGIN_CASE */
void SDV_TLS13_MTC_CONN_CERT_API_TC001(void)
{
#ifndef HITLS_TLS_MTC
    SKIP_TEST();
#else
    HITLS_Config *sCfg = NULL;
    HITLS_Config *cCfg = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    uint8_t *certBuf = NULL;
    uint32_t certBufLen = 0;
    uint8_t *keyBuf = NULL;
    uint32_t keyBufLen = 0;
    HITLS_X509_Cert *saCert = NULL;
    HITLS_X509_Cert *altSaCert = NULL;
    HITLS_X509_Cert *altLmCert = NULL;
    CRYPT_EAL_PkeyCtx *mtcKey = NULL;
    CRYPT_EAL_PkeyCtx *altSaKey = NULL;
    CRYPT_EAL_PkeyCtx *altLmKey = NULL;
    CRYPT_EAL_PkeyCtx *wrongKey = NULL;

    FRAME_Init();

    /* 1. NULL ctx checks */
    ASSERT_EQ(HITLS_LoadMtcCertAndKeyFile(NULL, HITLS_MTC_CERT_MODE_STANDALONE,
        MTC_TEST_CERT_DIR "standalone_mtc.pem", TLS_PARSE_FORMAT_PEM,
        MTC_TEST_CERT_DIR "mtc_server.key", TLS_PARSE_FORMAT_PEM), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_LoadMtcCertAndKeyBuffer(NULL, HITLS_MTC_CERT_MODE_LANDMARK,
        (const uint8_t *)"x", 1u, TLS_PARSE_FORMAT_PEM,
        (const uint8_t *)"y", 1u, TLS_PARSE_FORMAT_PEM), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_SetMtcCertAndKey(NULL, HITLS_MTC_CERT_MODE_STANDALONE,
        NULL, NULL, NULL, 0, false), HITLS_NULL_INPUT);

    /* Base server config: ONLY X.509 loaded (no MTC certs). */
    sCfg = HITLS_CFG_NewTLS13Config();
    cCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL && cCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadCertFile(sCfg, MTC_TEST_CERT_DIR "x509.crt", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadKeyFile(sCfg, MTC_TEST_CERT_DIR "x509.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, true), HITLS_SUCCESS);

    static const uint8_t saReq[] = {0x06, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
    static const uint8_t lmReq[] = {0x09, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2a};
    bool useMtc = false;
    bool useLandmark = false;

    /* 2. Per-connection HITLS_LoadMtcCertAndKeyFile (standalone) */
    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(server != NULL && client != NULL);
    ASSERT_EQ(HITLS_LoadMtcCertAndKeyFile(server->ssl, HITLS_MTC_CERT_MODE_STANDALONE,
        MTC_TEST_CERT_DIR "standalone_mtc.pem", TLS_PARSE_FORMAT_PEM,
        MTC_TEST_CERT_DIR "mtc_server.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, saReq, sizeof(saReq)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, false);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(client->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, false);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    /* 3. Per-connection HITLS_LoadMtcCertAndKeyBuffer (landmark) */
    ASSERT_EQ(BSL_SAL_ReadFile(MTC_TEST_CERT_DIR "landmark_mtc.pem", &certBuf, &certBufLen), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ReadFile(MTC_TEST_CERT_DIR "mtc_server.key", &keyBuf, &keyBufLen), BSL_SUCCESS);
    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(server != NULL && client != NULL);
    ASSERT_EQ(HITLS_LoadMtcCertAndKeyBuffer(server->ssl, HITLS_MTC_CERT_MODE_LANDMARK,
        certBuf, certBufLen, TLS_PARSE_FORMAT_PEM,
        keyBuf, keyBufLen, TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, lmReq, sizeof(lmReq)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, true);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(client->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, false);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;
    BSL_SAL_FREE(certBuf);
    BSL_SAL_FREE(keyBuf);

    /* 4. Per-connection HITLS_SetMtcCertAndKey (mismatched key fails cleanly; valid pair succeeds) */
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, MTC_TEST_CERT_DIR "standalone_mtc.pem", &saCert),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_PEM, CRYPT_PRIKEY_ECC,
        MTC_TEST_CERT_DIR "mtc_server.key", NULL, 0, &mtcKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_PEM, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
        MTC_TEST_CERT_DIR "x509.key", NULL, 0, &wrongKey), CRYPT_SUCCESS);

    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(server != NULL && client != NULL);
    ASSERT_NE(HITLS_SetMtcCertAndKey(server->ssl, HITLS_MTC_CERT_MODE_STANDALONE,
        saCert, wrongKey, NULL, 0, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMtcCertAndKey(server->ssl, HITLS_MTC_CERT_MODE_STANDALONE,
        saCert, mtcKey, NULL, 0, false), HITLS_SUCCESS);
    saCert = NULL;
    mtcKey = NULL;
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, saReq, sizeof(saReq)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, false);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    /* 5. Confirm parent sCfg remained untouched (no MTC certs -> falls back to X.509) */
    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(server != NULL && client != NULL);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, saReq, sizeof(saReq)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, false);
    ASSERT_EQ(useLandmark, false);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    /* 6. T3.5 conn_cert.c: pre-loaded parent MTC config, single-conn replacement isolation (isClone=true/false),
     *    and failed replacement preserving existing slot. */
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyFile(sCfg, HITLS_MTC_CERT_MODE_STANDALONE,
        MTC_TEST_CERT_DIR "standalone_mtc.pem", TLS_PARSE_FORMAT_PEM,
        MTC_TEST_CERT_DIR "mtc_server.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyFile(sCfg, HITLS_MTC_CERT_MODE_LANDMARK,
        MTC_TEST_CERT_DIR "landmark_mtc.pem", TLS_PARSE_FORMAT_PEM,
        MTC_TEST_CERT_DIR "mtc_server.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);

    static const uint8_t altCaId[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x05};
    static const uint8_t altSaReq[] = {0x06, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x05};
    static const uint8_t altLmAnchor[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x05, 0x01, 0x01, 0x07};
    static const uint8_t altLmPat[] = {
        0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e,
        0x03, 0x03, 0x01, 0x01, 0x05, 0x05,
        0x02, 0x02, 0x01, 0x01, 0x07, 0x80
    };
    static const uint8_t altLmReq[] = {0x09, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x05, 0x02, 0x01, 0x07};

    ASSERT_TRUE(BuildVerifiableLandmarkMtcCert(CRYPT_ECC_NISTP256, CRYPT_MD_SHA256,
        altCaId, sizeof(altCaId), &altSaCert, &altSaKey, NULL, NULL));
    ASSERT_TRUE(BuildVerifiableLandmarkMtcCert(CRYPT_ECC_NISTP256, CRYPT_MD_SHA256,
        altCaId, sizeof(altCaId), &altLmCert, &altLmKey, NULL, NULL));

    /* 6a. Failed single-conn replacements (landmark missing props, wrong key, mismatched props) preserve old slots. */
    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(server != NULL && client != NULL);
    ASSERT_EQ(HITLS_SetMtcCertAndKey(server->ssl, HITLS_MTC_CERT_MODE_LANDMARK,
        altLmCert, altLmKey, NULL, 0, true), HITLS_MTC_ERR_PROPS_ABSENT);
    ASSERT_NE(HITLS_SetMtcCertAndKey(server->ssl, HITLS_MTC_CERT_MODE_STANDALONE,
        altSaCert, wrongKey, NULL, 0, true), HITLS_SUCCESS);
    uint8_t altProps[128];
    uint32_t altPropsLen = TlsMtcBuildPropsBlob(altCaId, sizeof(altCaId), NULL, 0, altProps, sizeof(altProps));
    ASSERT_TRUE(altPropsLen > 0u);
    ASSERT_EQ(HITLS_SetMtcCertAndKey(server->ssl, HITLS_MTC_CERT_MODE_LANDMARK,
        altLmCert, altLmKey, altProps, altPropsLen, true), HITLS_MTC_ERR_PROPS_ID_MISMATCH);

    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, lmReq, sizeof(lmReq)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, true);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    /* 6b. Replace standalone on single conn with isClone=true and immediately free caller's cert/key. */
    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(server != NULL && client != NULL);
    ASSERT_EQ(HITLS_SetMtcCertAndKey(server->ssl, HITLS_MTC_CERT_MODE_STANDALONE,
        altSaCert, altSaKey, NULL, 0, true), HITLS_SUCCESS);
    HITLS_X509_CertFree(altSaCert);
    altSaCert = NULL;
    CRYPT_EAL_PkeyFreeCtx(altSaKey);
    altSaKey = NULL;
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, altSaReq, sizeof(altSaReq)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, false);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    /* Sibling connection from parent sCfg STILL serves original saReq and does NOT match altSaReq. */
    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(server != NULL && client != NULL);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, altSaReq, sizeof(altSaReq)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, false);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    /* 6c. Replace landmark on single conn with isClone=false (ownership transfer), verify isolation & preservation. */
    altPropsLen = TlsMtcBuildPropsBlob(altLmAnchor, sizeof(altLmAnchor), altLmPat, sizeof(altLmPat),
        altProps, sizeof(altProps));
    ASSERT_TRUE(altPropsLen > 0u);
    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(server != NULL && client != NULL);
    ASSERT_EQ(HITLS_SetMtcCertAndKey(server->ssl, HITLS_MTC_CERT_MODE_LANDMARK,
        altLmCert, altLmKey, altProps, altPropsLen, false), HITLS_SUCCESS);
    altLmCert = NULL;
    altLmKey = NULL;
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, altLmReq, sizeof(altLmReq)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, true);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    /* Parent sCfg STILL serves original lmReq and does NOT match altLmReq. */
    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(server != NULL && client != NULL);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, lmReq, sizeof(lmReq)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, true);

EXIT:
    BSL_SAL_FREE(certBuf);
    BSL_SAL_FREE(keyBuf);
    HITLS_X509_CertFree(saCert);
    HITLS_X509_CertFree(altSaCert);
    HITLS_X509_CertFree(altLmCert);
    CRYPT_EAL_PkeyFreeCtx(mtcKey);
    CRYPT_EAL_PkeyFreeCtx(altSaKey);
    CRYPT_EAL_PkeyFreeCtx(altLmKey);
    CRYPT_EAL_PkeyFreeCtx(wrongKey);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(sCfg);
#endif
}
/* END_CASE */

#define TEST_SESS_OBJ_MTC_MODE 0x010Fu
#define TEST_SESS_OBJ_UNKNOWN_TAIL 0x0110u
#define TEST_SESS_MTC_MODE_X509 0u
#define TEST_SESS_MTC_MODE_STANDALONE 1u
#define TEST_SESS_MTC_MODE_LANDMARK 2u
#define TEST_SESS_COMPAT_START_TIME UINT64_C(1700000000)
#define TEST_SESS_COMPAT_TIMEOUT UINT64_C(7200)
#define TEST_SESS_COMPAT_AGE_ADD 0x12345678u
#define TEST_SESS_MTC_TLV_LEN (TLV_HEADER_LENGTH + 1u)

static HITLS_Session *BuildDeterministicSessionForMtcCompat(uint16_t version, bool withTicket)
{
    uint8_t masterKey[32];
    for (uint32_t i = 0; i < sizeof(masterKey); i++) {
        masterKey[i] = (uint8_t)(0x10u + i);
    }
    uint8_t sessionId[] = {0xA1u, 0xB2u, 0xC3u, 0xD4u};
    uint8_t ticketBytes[] = {0x51u, 0x52u, 0x53u, 0x54u, 0x55u, 0x56u};
    uint16_t cipherSuite = (version == HITLS_VERSION_TLS13 || version == HITLS_VERSION_DTLS13) ?
        HITLS_AES_128_GCM_SHA256 : HITLS_RSA_WITH_AES_128_GCM_SHA256;

    HITLS_Session *sess = HITLS_SESS_New();
    if (sess == NULL) {
        return NULL;
    }
    if (HITLS_SESS_SetProtocolVersion(sess, version) != HITLS_SUCCESS ||
        HITLS_SESS_SetCipherSuite(sess, cipherSuite) != HITLS_SUCCESS ||
        HITLS_SESS_SetMasterKey(sess, masterKey, sizeof(masterKey)) != HITLS_SUCCESS ||
        SESS_SetStartTime(sess, TEST_SESS_COMPAT_START_TIME) != HITLS_SUCCESS ||
        HITLS_SESS_SetTimeout(sess, TEST_SESS_COMPAT_TIMEOUT) != HITLS_SUCCESS ||
        HITLS_SESS_SetSessionId(sess, sessionId, sizeof(sessionId)) != HITLS_SUCCESS ||
        HITLS_SESS_SetHaveExtMasterSecret(sess, 1u) != HITLS_SUCCESS ||
        SESS_SetVerifyResult(sess, HITLS_SUCCESS) != HITLS_SUCCESS ||
        SESS_SetTicketAgeAdd(sess, TEST_SESS_COMPAT_AGE_ADD) != HITLS_SUCCESS) {
        HITLS_SESS_Free(sess);
        return NULL;
    }
    if (withTicket && SESS_SetTicket(sess, ticketBytes, sizeof(ticketBytes)) != HITLS_SUCCESS) {
        HITLS_SESS_Free(sess);
        return NULL;
    }
    return sess;
}

static bool PackExpectedNormalSessionBytes(uint16_t version, bool withTicket, uint8_t *outBuf, uint32_t outCap,
    uint32_t *outLen, uint32_t *ageAddOffsetOut)
{
    uint16_t ver = version;
    uint16_t cipherSuite = (version == HITLS_VERSION_TLS13 || version == HITLS_VERSION_DTLS13) ?
        HITLS_AES_128_GCM_SHA256 : HITLS_RSA_WITH_AES_128_GCM_SHA256;
    uint8_t masterKey[32];
    for (uint32_t i = 0; i < sizeof(masterKey); i++) {
        masterKey[i] = (uint8_t)(0x10u + i);
    }
    uint64_t startTime = TEST_SESS_COMPAT_START_TIME;
    uint64_t timeout = TEST_SESS_COMPAT_TIMEOUT;
    uint8_t sessionId[] = {0xA1u, 0xB2u, 0xC3u, 0xD4u};
    uint8_t haveEms = 1u;
    int32_t verifyResult = HITLS_SUCCESS;
    uint32_t ageAdd = TEST_SESS_COMPAT_AGE_ADD;
    uint8_t ticketBytes[] = {0x51u, 0x52u, 0x53u, 0x54u, 0x55u, 0x56u};

    const BSL_Tlv items[] = {
        {SESS_OBJ_VERSION, (uint32_t)sizeof(ver), (uint8_t *)&ver},
        {SESS_OBJ_CIPHER_SUITE, (uint32_t)sizeof(cipherSuite), (uint8_t *)&cipherSuite},
        {SESS_OBJ_MASTER_SECRET, (uint32_t)sizeof(masterKey), masterKey},
        {SESS_OBJ_START_TIME, (uint32_t)sizeof(startTime), (uint8_t *)&startTime},
        {SESS_OBJ_TIMEOUT, (uint32_t)sizeof(timeout), (uint8_t *)&timeout},
        {SESS_OBJ_SESSION_ID, (uint32_t)sizeof(sessionId), sessionId},
        {SESS_OBJ_SUPPORT_EXTEND_MASTER_SECRET, (uint32_t)sizeof(haveEms), &haveEms},
        {SESS_OBJ_VERIFY_RESULT, (uint32_t)sizeof(verifyResult), (uint8_t *)&verifyResult},
        {SESS_OBJ_AGE_ADD, (uint32_t)sizeof(ageAdd), (uint8_t *)&ageAdd},
        {SESS_OBJ_TICKET, (uint32_t)sizeof(ticketBytes), ticketBytes},
    };
    uint32_t count = withTicket ? (uint32_t)(sizeof(items) / sizeof(items[0])) :
        (uint32_t)(sizeof(items) / sizeof(items[0]) - 1u);
    uint32_t offset = 0;
    for (uint32_t i = 0; i < count; i++) {
        if (items[i].type == SESS_OBJ_AGE_ADD && ageAddOffsetOut != NULL) {
            *ageAddOffsetOut = offset;
        }
        uint32_t used = 0;
        if (BSL_TLV_Pack(&items[i], &outBuf[offset], outCap - offset, &used) != BSL_SUCCESS) {
            return false;
        }
        offset += used;
    }
    *outLen = offset;
    return true;
}

static uint32_t AppendRawTlv(uint8_t *buf, uint32_t offset, uint32_t cap,
    uint32_t type, uint32_t declaredLen, const uint8_t *val, uint32_t valBytesToWrite)
{
    if (offset + TLV_HEADER_LENGTH + valBytesToWrite > cap) {
        return 0;
    }
    BSL_Uint32ToByte(type, &buf[offset]);
    BSL_Uint32ToByte(declaredLen, &buf[offset + sizeof(uint32_t)]);
    if (valBytesToWrite > 0u && val != NULL) {
        (void)memcpy(&buf[offset + TLV_HEADER_LENGTH], val, valBytesToWrite);
    }
    return offset + TLV_HEADER_LENGTH + valBytesToWrite;
}

static int32_t EncryptPlaintextAsTicket(const uint8_t *ticketKey, uint8_t ivSeed,
    const uint8_t *plain, uint32_t plainLen, uint8_t **ticketOut, uint32_t *ticketLenOut)
{
    uint32_t hdrLen = HITLS_TICKET_KEY_NAME_SIZE + HITLS_TICKET_IV_SIZE + (uint32_t)sizeof(uint32_t);
    uint32_t bufCap = hdrLen + plainLen + HITLS_TICKET_KEY_SIZE;
    uint8_t *buf = (uint8_t *)BSL_SAL_Calloc(1u, bufCap);
    if (buf == NULL) {
        return HITLS_MEMALLOC_FAIL;
    }
    uint8_t iv[HITLS_TICKET_IV_SIZE];
    for (uint32_t i = 0; i < sizeof(iv); i++) {
        iv[i] = (uint8_t)(ivSeed + i);
    }
    (void)memcpy(buf, ticketKey, HITLS_TICKET_KEY_NAME_SIZE);
    (void)memcpy(buf + HITLS_TICKET_KEY_NAME_SIZE, iv, HITLS_TICKET_IV_SIZE);

    HITLS_CipherParameters cipher = {0};
    cipher.type = HITLS_AEAD_CIPHER;
    cipher.algo = HITLS_CIPHER_AES_256_GCM;
    cipher.key = ticketKey + HITLS_TICKET_KEY_NAME_SIZE;
    cipher.keyLen = HITLS_TICKET_KEY_SIZE;
    cipher.iv = iv;
    cipher.ivLen = HITLS_TICKET_IV_SIZE;
    cipher.aad = iv;
    cipher.aadLen = HITLS_TICKET_IV_SIZE;

    uint32_t encLen = bufCap - hdrLen;
    int32_t ret = SAL_CRYPT_Encrypt(NULL, NULL, &cipher, plain, plainLen, buf + hdrLen, &encLen);
    if (ret != HITLS_SUCCESS) {
        BSL_SAL_FREE(buf);
        return ret;
    }
    BSL_Uint32ToByte(encLen, buf + HITLS_TICKET_KEY_NAME_SIZE + HITLS_TICKET_IV_SIZE);
    *ticketOut = buf;
    *ticketLenOut = hdrLen + encLen;
    return HITLS_SUCCESS;
}

/** @
* @test     UT_TLS_SESS_MTC_COMPAT_ENCODING_TC001
* @title    Verify C08 normal TLS 1.3/1.2 session byte-for-byte ON/OFF encoding compatibility and MTC TLV rules.
* @precon   nan
* @brief    1. Verify TLS 1.3 normal X.509 and TLS 1.2 sessions (with and without SESS_OBJ_TICKET) omit
*              SESS_OBJ_MTC_MODE (0x010F) and match exact canonical TLV bytes on encode and decode+re-encode.
*           2. Verify ON decoding missing 0x010F produces SESS_MTC_MODE_X509 (including on a reused landmark session).
*           3. Verify TLS 1.3 standalone (1) and landmark (2) sessions (with and without SESS_OBJ_TICKET)
*              encode/decode exact 9-byte 0x010F TLV under ON and are rejected cleanly (NULL session) under OFF.
* @expect   Normal sessions produce identical byte-for-byte encodings across ON/OFF; MTC sessions work in ON and
*           fail closed with HITLS_SESS_ERR_DECODE_TICKET and NULL output in OFF.
@ */
/* BEGIN_CASE */
void UT_TLS_SESS_MTC_COMPAT_ENCODING_TC001(void)
{
    FRAME_Init();
    HITLS_Session *sess = NULL;
    HITLS_Session *decoded = NULL;
    uint8_t expected[512];
    uint8_t encoded[512];
    uint8_t reencoded[512];
    uint8_t mtcExpected[512];
    uint32_t expectedLen = 0;
    uint32_t encLen = 0;
    uint32_t usedLen = 0;
    uint32_t valOff = 0;
    uint32_t valLen = 0;
    uint8_t *ticket = NULL;
    uint32_t ticketLen = 0;

#ifdef HITLS_TLS_MTC
    ASSERT_EQ(TEST_SESS_OBJ_MTC_MODE, (uint32_t)SESS_OBJ_MTC_MODE);
    ASSERT_EQ(TEST_SESS_MTC_MODE_X509, (uint32_t)SESS_MTC_MODE_X509);
    ASSERT_EQ(TEST_SESS_MTC_MODE_STANDALONE, (uint32_t)SESS_MTC_MODE_STANDALONE);
    ASSERT_EQ(TEST_SESS_MTC_MODE_LANDMARK, (uint32_t)SESS_MTC_MODE_LANDMARK);
#endif

    const uint16_t versions[2] = {HITLS_VERSION_TLS13, HITLS_VERSION_TLS12};
    for (uint32_t v = 0; v < 2u; v++) {
        for (int withTicket = 0; withTicket <= 1; withTicket++) {
            TestErrClear();
            ASSERT_TRUE(PackExpectedNormalSessionBytes(versions[v], withTicket != 0,
                expected, sizeof(expected), &expectedLen, NULL));

            sess = BuildDeterministicSessionForMtcCompat(versions[v], withTicket != 0);
            ASSERT_TRUE(sess != NULL);

            ASSERT_EQ(HITLS_SESS_Encode(sess, NULL, 0, &encLen), HITLS_SUCCESS);
            ASSERT_EQ(encLen, expectedLen);
            ASSERT_EQ(HITLS_SESS_Encode(sess, encoded, sizeof(encoded), &usedLen), HITLS_SUCCESS);
            ASSERT_EQ(usedLen, expectedLen);
            ASSERT_EQ(memcmp(encoded, expected, expectedLen), 0);
            ASSERT_EQ(BSL_TLV_FindValuePos(TEST_SESS_OBJ_MTC_MODE, encoded, usedLen, &valOff, &valLen),
                BSL_TLV_ERR_NO_WANT_TYPE);
            TestErrClear();

            ASSERT_EQ(HITLS_SESS_Decode(&decoded, expected, expectedLen), HITLS_SUCCESS);
            ASSERT_TRUE(decoded != NULL);
            ASSERT_EQ(SESS_GetTicket(decoded, &ticket, &ticketLen), HITLS_SUCCESS);
            ASSERT_EQ(ticketLen > 0u, withTicket != 0);
#ifdef HITLS_TLS_MTC
            ASSERT_EQ(decoded->mtcMode, SESS_MTC_MODE_X509);
#endif
            ASSERT_EQ(HITLS_SESS_Encode(decoded, NULL, 0, &encLen), HITLS_SUCCESS);
            ASSERT_EQ(encLen, expectedLen);
            ASSERT_EQ(HITLS_SESS_Encode(decoded, reencoded, sizeof(reencoded), &usedLen), HITLS_SUCCESS);
            ASSERT_EQ(usedLen, expectedLen);
            ASSERT_EQ(memcmp(reencoded, expected, expectedLen), 0);
            ASSERT_TRUE(TestIsErrStackEmpty());

#ifdef HITLS_TLS_MTC
            /* Re-decoding a normal session into a reused landmark session resets mtcMode to X.509. */
            decoded->mtcMode = SESS_MTC_MODE_LANDMARK;
            ASSERT_EQ(SESS_Decode(decoded, expected, expectedLen), HITLS_SUCCESS);
            ASSERT_EQ(decoded->mtcMode, SESS_MTC_MODE_X509);
            ASSERT_TRUE(TestIsErrStackEmpty());

            /* TLS 1.2 MUST NOT write SESS_OBJ_MTC_MODE even if mtcMode was set in memory. */
            if (versions[v] == HITLS_VERSION_TLS12) {
                sess->mtcMode = SESS_MTC_MODE_STANDALONE;
                ASSERT_EQ(HITLS_SESS_Encode(sess, NULL, 0, &encLen), HITLS_SUCCESS);
                ASSERT_EQ(encLen, expectedLen);
                ASSERT_EQ(HITLS_SESS_Encode(sess, encoded, sizeof(encoded), &usedLen), HITLS_SUCCESS);
                ASSERT_EQ(usedLen, expectedLen);
                ASSERT_EQ(memcmp(encoded, expected, expectedLen), 0);
                ASSERT_TRUE(TestIsErrStackEmpty());
            }
#endif
            HITLS_SESS_Free(decoded);
            decoded = NULL;
            HITLS_SESS_Free(sess);
            sess = NULL;
        }
    }

    /* TLS 1.3 standalone (1) and landmark (2) with and without optional SESS_OBJ_TICKET. */
    const uint8_t mtcModes[2] = {TEST_SESS_MTC_MODE_STANDALONE, TEST_SESS_MTC_MODE_LANDMARK};
    for (uint32_t m = 0; m < 2u; m++) {
        for (int withTicket = 0; withTicket <= 1; withTicket++) {
            TestErrClear();
            ASSERT_TRUE(PackExpectedNormalSessionBytes(HITLS_VERSION_TLS13, withTicket != 0,
                expected, sizeof(expected), &expectedLen, NULL));
            (void)memcpy(mtcExpected, expected, expectedLen);
            uint32_t mtcExpectedLen = AppendRawTlv(mtcExpected, expectedLen, sizeof(mtcExpected),
                TEST_SESS_OBJ_MTC_MODE, 1u, &mtcModes[m], 1u);
            ASSERT_EQ(mtcExpectedLen, expectedLen + TEST_SESS_MTC_TLV_LEN);

#ifdef HITLS_TLS_MTC
            uint8_t expectMode = (mtcModes[m] == TEST_SESS_MTC_MODE_LANDMARK) ?
                SESS_MTC_MODE_LANDMARK : SESS_MTC_MODE_STANDALONE;
            sess = BuildDeterministicSessionForMtcCompat(HITLS_VERSION_TLS13, withTicket != 0);
            ASSERT_TRUE(sess != NULL);
            sess->mtcMode = expectMode;

            ASSERT_EQ(HITLS_SESS_Encode(sess, NULL, 0, &encLen), HITLS_SUCCESS);
            ASSERT_EQ(encLen, mtcExpectedLen);
            ASSERT_EQ(HITLS_SESS_Encode(sess, encoded, sizeof(encoded), &usedLen), HITLS_SUCCESS);
            ASSERT_EQ(usedLen, mtcExpectedLen);
            ASSERT_EQ(memcmp(encoded, mtcExpected, mtcExpectedLen), 0);

            ASSERT_EQ(HITLS_SESS_Decode(&decoded, mtcExpected, mtcExpectedLen), HITLS_SUCCESS);
            ASSERT_TRUE(decoded != NULL);
            ASSERT_EQ(decoded->mtcMode, expectMode);
            ASSERT_EQ(SESS_GetTicket(decoded, &ticket, &ticketLen), HITLS_SUCCESS);
            ASSERT_EQ(ticketLen > 0u, withTicket != 0);

            ASSERT_EQ(HITLS_SESS_Encode(decoded, reencoded, sizeof(reencoded), &usedLen), HITLS_SUCCESS);
            ASSERT_EQ(usedLen, mtcExpectedLen);
            ASSERT_EQ(memcmp(reencoded, mtcExpected, mtcExpectedLen), 0);
            ASSERT_TRUE(TestIsErrStackEmpty());

            HITLS_SESS_Free(decoded);
            decoded = NULL;
            HITLS_SESS_Free(sess);
            sess = NULL;
#else
            /* OFF build MUST reject any session encoding carrying SESS_OBJ_MTC_MODE (0x010F). */
            ASSERT_EQ(HITLS_SESS_Decode(&decoded, mtcExpected, mtcExpectedLen), HITLS_SESS_ERR_DECODE_TICKET);
            ASSERT_TRUE(decoded == NULL);
            ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
            ASSERT_TRUE(TestIsErrStackEmpty());
#endif
        }
    }

EXIT:
    HITLS_SESS_Free(decoded);
    HITLS_SESS_Free(sess);
}
/* END_CASE */

/** @
* @test     UT_TLS_SESS_MTC_INVALID_TLV_TC001
* @title    Reject malformed, illegal, wrong-version, truncated, duplicate, and unknown-trailing MTC session TLVs.
* @precon   nan
* @brief    1. Feed illegal 0x010F mode values (0, 3, 255), non-TLS 1.3 versions (TLS 1.2, DTLS 1.2, DTLS 1.3),
*              invalid TLV lengths (0, 2), truncated TLV header/value, duplicate 0x010F, out-of-order 0x010F before
*              SESS_OBJ_TICKET, unknown trailing bytes/TLV, and truncated mandatory prefix before SESS_OBJ_AGE_ADD.
*           2. Under ON, also verify SESS_Encode rejects invalid mtcMode and short output buffer cleanly.
* @expect   All invalid decode inputs fail with HITLS_SESS_ERR_DECODE_TICKET, return NULL session, and keep single
*           error-stack push discipline.
@ */
/* BEGIN_CASE */
void UT_TLS_SESS_MTC_INVALID_TLV_TC001(void)
{
    FRAME_Init();
    HITLS_Session *decoded = NULL;
#ifdef HITLS_TLS_MTC
    HITLS_Session *sess = NULL;
#endif
    uint8_t base[512];
    uint8_t bad[512];
    uint32_t baseLen = 0;
    uint32_t ageAddOff = 0;
    uint32_t badLen = 0;

    for (int withTicket = 0; withTicket <= 1; withTicket++) {
        ASSERT_TRUE(PackExpectedNormalSessionBytes(HITLS_VERSION_TLS13, withTicket != 0,
            base, sizeof(base), &baseLen, &ageAddOff));

        /* 1. Illegal mode values in 0x010F: 0 (X.509), 3, 0xFF */
        const uint8_t badModes[] = {0u, 3u, 0xFFu};
        for (uint32_t i = 0; i < sizeof(badModes); i++) {
            (void)memcpy(bad, base, baseLen);
            badLen = AppendRawTlv(bad, baseLen, sizeof(bad), TEST_SESS_OBJ_MTC_MODE, 1u, &badModes[i], 1u);
            ASSERT_TRUE(badLen > baseLen);
            TestErrClear();
            ASSERT_EQ(HITLS_SESS_Decode(&decoded, bad, badLen), HITLS_SESS_ERR_DECODE_TICKET);
            ASSERT_TRUE(decoded == NULL);
            ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
            ASSERT_TRUE(TestIsErrStackEmpty());
        }

        /* 2. Invalid 0x010F TLV lengths: length == 0 and length == 2 */
        (void)memcpy(bad, base, baseLen);
        badLen = AppendRawTlv(bad, baseLen, sizeof(bad), TEST_SESS_OBJ_MTC_MODE, 0u, NULL, 0u);
        ASSERT_EQ(badLen, baseLen + TLV_HEADER_LENGTH);
        TestErrClear();
        ASSERT_EQ(HITLS_SESS_Decode(&decoded, bad, badLen), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(decoded == NULL);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(TestIsErrStackEmpty());

        const uint8_t twoBytes[2] = {TEST_SESS_MTC_MODE_STANDALONE, 0u};
        (void)memcpy(bad, base, baseLen);
        badLen = AppendRawTlv(bad, baseLen, sizeof(bad), TEST_SESS_OBJ_MTC_MODE, 2u, twoBytes, 2u);
        ASSERT_EQ(badLen, baseLen + TLV_HEADER_LENGTH + 2u);
        TestErrClear();
        ASSERT_EQ(HITLS_SESS_Decode(&decoded, bad, badLen), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(decoded == NULL);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(TestIsErrStackEmpty());

        /* 3. Truncated 0x010F TLV: partial header (1, 4, 7 bytes) and missing 1-byte value (8 bytes) */
        const uint8_t validMode = TEST_SESS_MTC_MODE_STANDALONE;
        (void)memcpy(bad, base, baseLen);
        badLen = AppendRawTlv(bad, baseLen, sizeof(bad), TEST_SESS_OBJ_MTC_MODE, 1u, &validMode, 1u);
        const uint32_t truncTailLens[] = {1u, 4u, 7u, TLV_HEADER_LENGTH};
        for (uint32_t i = 0; i < sizeof(truncTailLens) / sizeof(truncTailLens[0]); i++) {
            TestErrClear();
            ASSERT_EQ(HITLS_SESS_Decode(&decoded, bad, baseLen + truncTailLens[i]), HITLS_SESS_ERR_DECODE_TICKET);
            ASSERT_TRUE(decoded == NULL);
            ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
            ASSERT_TRUE(TestIsErrStackEmpty());
        }

        /* 4. Duplicate 0x010F TLV (same and different mode values) */
        const uint8_t mode2 = TEST_SESS_MTC_MODE_LANDMARK;
        (void)memcpy(bad, base, baseLen);
        badLen = AppendRawTlv(bad, baseLen, sizeof(bad), TEST_SESS_OBJ_MTC_MODE, 1u, &validMode, 1u);
        badLen = AppendRawTlv(bad, badLen, sizeof(bad), TEST_SESS_OBJ_MTC_MODE, 1u, &validMode, 1u);
        TestErrClear();
        ASSERT_EQ(HITLS_SESS_Decode(&decoded, bad, badLen), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(decoded == NULL);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(TestIsErrStackEmpty());

        (void)memcpy(bad, base, baseLen);
        badLen = AppendRawTlv(bad, baseLen, sizeof(bad), TEST_SESS_OBJ_MTC_MODE, 1u, &validMode, 1u);
        badLen = AppendRawTlv(bad, badLen, sizeof(bad), TEST_SESS_OBJ_MTC_MODE, 1u, &mode2, 1u);
        TestErrClear();
        ASSERT_EQ(HITLS_SESS_Decode(&decoded, bad, badLen), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(decoded == NULL);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(TestIsErrStackEmpty());

        /* 5. Unknown trailing bytes (1B) and unknown trailing TLV (0x0110) after base and after valid 0x010F */
        (void)memcpy(bad, base, baseLen);
        bad[baseLen] = 0xAAu;
        TestErrClear();
        ASSERT_EQ(HITLS_SESS_Decode(&decoded, bad, baseLen + 1u), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(decoded == NULL);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(TestIsErrStackEmpty());

        const uint8_t zeroByte = 0u;
        (void)memcpy(bad, base, baseLen);
        badLen = AppendRawTlv(bad, baseLen, sizeof(bad), TEST_SESS_OBJ_UNKNOWN_TAIL, 1u, &zeroByte, 1u);
        TestErrClear();
        ASSERT_EQ(HITLS_SESS_Decode(&decoded, bad, badLen), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(decoded == NULL);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(TestIsErrStackEmpty());

        (void)memcpy(bad, base, baseLen);
        badLen = AppendRawTlv(bad, baseLen, sizeof(bad), TEST_SESS_OBJ_MTC_MODE, 1u, &validMode, 1u);
        bad[badLen] = 0xBBu;
        TestErrClear();
        ASSERT_EQ(HITLS_SESS_Decode(&decoded, bad, badLen + 1u), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(decoded == NULL);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(TestIsErrStackEmpty());

        (void)memcpy(bad, base, baseLen);
        badLen = AppendRawTlv(bad, baseLen, sizeof(bad), TEST_SESS_OBJ_MTC_MODE, 1u, &validMode, 1u);
        badLen = AppendRawTlv(bad, badLen, sizeof(bad), TEST_SESS_OBJ_UNKNOWN_TAIL, 1u, &zeroByte, 1u);
        TestErrClear();
        ASSERT_EQ(HITLS_SESS_Decode(&decoded, bad, badLen), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(decoded == NULL);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(TestIsErrStackEmpty());
    }

    /* 6. Wrong protocol versions carrying valid 0x010F (TLS 1.2, DTLS 1.2, DTLS 1.3) */
    const uint16_t wrongVersions[] = {HITLS_VERSION_TLS12, HITLS_VERSION_DTLS12, HITLS_VERSION_DTLS13};
    const uint8_t validModes[] = {TEST_SESS_MTC_MODE_STANDALONE, TEST_SESS_MTC_MODE_LANDMARK};
    for (uint32_t v = 0; v < sizeof(wrongVersions) / sizeof(wrongVersions[0]); v++) {
        ASSERT_TRUE(PackExpectedNormalSessionBytes(wrongVersions[v], true, base, sizeof(base), &baseLen, NULL));
        for (uint32_t m = 0; m < sizeof(validModes); m++) {
            (void)memcpy(bad, base, baseLen);
            badLen = AppendRawTlv(bad, baseLen, sizeof(bad), TEST_SESS_OBJ_MTC_MODE, 1u, &validModes[m], 1u);
            TestErrClear();
            ASSERT_EQ(HITLS_SESS_Decode(&decoded, bad, badLen), HITLS_SESS_ERR_DECODE_TICKET);
            ASSERT_TRUE(decoded == NULL);
            ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
            ASSERT_TRUE(TestIsErrStackEmpty());
        }
    }

    /* 7. Out-of-order: 0x010F placed before SESS_OBJ_TICKET */
    ASSERT_TRUE(PackExpectedNormalSessionBytes(HITLS_VERSION_TLS13, false, base, sizeof(base), &baseLen, &ageAddOff));
    const uint8_t standaloneMode = TEST_SESS_MTC_MODE_STANDALONE;
    const uint8_t dummyTicket[] = {0x51u, 0x52u, 0x53u};
    (void)memcpy(bad, base, baseLen);
    badLen = AppendRawTlv(bad, baseLen, sizeof(bad), TEST_SESS_OBJ_MTC_MODE, 1u, &standaloneMode, 1u);
    badLen = AppendRawTlv(bad, badLen, sizeof(bad), SESS_OBJ_TICKET, sizeof(dummyTicket),
        dummyTicket, sizeof(dummyTicket));
    TestErrClear();
    ASSERT_EQ(HITLS_SESS_Decode(&decoded, bad, badLen), HITLS_SESS_ERR_DECODE_TICKET);
    ASSERT_TRUE(decoded == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
    ASSERT_TRUE(TestIsErrStackEmpty());

    /* 8. Mandatory prefix integrity preserved: empty buffer, truncated right before AGE_ADD, and mid-AGE_ADD */
    const uint32_t prefixTruncLens[] = {0u, ageAddOff, ageAddOff + 6u};
    for (uint32_t i = 0; i < sizeof(prefixTruncLens) / sizeof(prefixTruncLens[0]); i++) {
        TestErrClear();
        ASSERT_EQ(HITLS_SESS_Decode(&decoded, base, prefixTruncLens[i]), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(decoded == NULL);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_SESS_ERR_DECODE_TICKET);
        ASSERT_TRUE(TestIsErrStackEmpty());
    }

#ifdef HITLS_TLS_MTC
    /* 9. ON encode checks: invalid mtcMode rejected cleanly without polluting size-query error stack; short buf fails */
    sess = BuildDeterministicSessionForMtcCompat(HITLS_VERSION_TLS13, false);
    ASSERT_TRUE(sess != NULL);
    sess->mtcMode = 3u;
    uint32_t encLen = 0;
    uint32_t usedLen = 0;
    TestErrClear();
    ASSERT_EQ(HITLS_SESS_Encode(sess, NULL, 0, &encLen), HITLS_SUCCESS);
    ASSERT_EQ(encLen, baseLen);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_EQ(HITLS_SESS_Encode(sess, bad, sizeof(bad), &usedLen), HITLS_INVALID_INPUT);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_INVALID_INPUT);
    ASSERT_TRUE(TestIsErrStackEmpty());

    sess->mtcMode = SESS_MTC_MODE_STANDALONE;
    ASSERT_EQ(HITLS_SESS_Encode(sess, NULL, 0, &encLen), HITLS_SUCCESS);
    ASSERT_EQ(encLen, baseLen + TEST_SESS_MTC_TLV_LEN);
    ASSERT_NE(HITLS_SESS_Encode(sess, bad, encLen - 1u, &usedLen), HITLS_SUCCESS);
    ASSERT_TRUE(TestIsErrStackNotEmpty());
    TestErrClear();
#endif

EXIT:
    HITLS_SESS_Free(decoded);
#ifdef HITLS_TLS_MTC
    HITLS_SESS_Free(sess);
#endif
}
/* END_CASE */

/** @
* @test     SDV_TLS13_OFF_MTC_TICKET_FALLBACK_TC001
* @title    Verify server ticket decrypt/resume behavior for normal vs MTC (0x010F) tickets across ON and OFF builds.
* @precon   nan
* @brief    1. Complete a normal TLS 1.3 handshake with a shared session ticket key and obtain the server's encoded
*              session plaintext.
*           2. Re-encrypt control normal plaintext, standalone (1) / landmark (2) 0x010F plaintexts, and illegal
*              0x010F (0, 3) plaintexts into authentic AES-256-GCM session tickets.
*           3. Test both direct SESSMGR_DecryptSessionTicket and full TLS 1.3 resumption handshakes against a server
*              with normal X.509 fallback configured.
* @expect   Control normal ticket resumes in both ON and OFF. Standalone/landmark MTC tickets are rejected for reuse
*           in OFF (returning NULL session and completing a fresh full X.509 handshake with reused=false on both ends)
*           and resume with exact negotiated MTC info in ON. Illegal 0x010F tickets fall back to full handshake in both.
@ */
/* BEGIN_CASE */
void SDV_TLS13_OFF_MTC_TICKET_FALLBACK_TC001(void)
{
    FRAME_Init();
    HITLS_Config *cCfg = NULL;
    HITLS_Config *sCfg = NULL;
#ifdef HITLS_TLS_MTC
    HITLS_Config *cCfgMtcOff = NULL;
    HITLS_Config *sCfgMtcOff = NULL;
#endif
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Session *serverSess = NULL;
    HITLS_Session *clientSess = NULL;
    HITLS_Session *testClientSess = NULL;
    HITLS_Session *decSess = NULL;
    uint8_t *basePlain = NULL;
    uint8_t *casePlain = NULL;
    uint8_t *ticketBuf = NULL;

    uint8_t ticketKey[HITLS_TICKET_KEY_NAME_SIZE + HITLS_TICKET_KEY_SIZE + HITLS_TICKET_KEY_SIZE];
    for (uint32_t i = 0; i < sizeof(ticketKey); i++) {
        ticketKey[i] = (uint8_t)(0x30u + i);
    }

    cCfg = HITLS_CFG_NewTLS13Config();
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(cCfg != NULL && sCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetTicketNums(sCfg, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionTicketKey(sCfg, ticketKey, sizeof(ticketKey)), HITLS_SUCCESS);
#ifdef HITLS_TLS_MTC
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    cCfgMtcOff = HITLS_CFG_NewTLS13Config();
    sCfgMtcOff = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(cCfgMtcOff != NULL && sCfgMtcOff != NULL);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfgMtcOff, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetTicketNums(sCfgMtcOff, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionTicketKey(sCfgMtcOff, ticketKey, sizeof(ticketKey)), HITLS_SUCCESS);
#endif

    /* Initial full TLS 1.3 handshake to obtain matching resumePsk and server session plaintext. */
    client = FRAME_CreateLink(cCfg, BSL_UIO_TCP);
    server = FRAME_CreateLink(sCfg, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    uint8_t dummy[1] = {0};
    uint32_t readLen = 0;
    ASSERT_EQ(HITLS_Read(client->ssl, dummy, sizeof(dummy), &readLen), HITLS_REC_NORMAL_RECV_BUF_EMPTY);

    serverSess = HITLS_GetDupSession(server->ssl);
    clientSess = HITLS_GetDupSession(client->ssl);
    ASSERT_TRUE(serverSess != NULL && clientSess != NULL);

    uint32_t basePlainLen = 0;
    uint32_t usedLen = 0;
    ASSERT_EQ(HITLS_SESS_Encode(serverSess, NULL, 0, &basePlainLen), HITLS_SUCCESS);
    ASSERT_TRUE(basePlainLen > 0u);
    basePlain = (uint8_t *)BSL_SAL_Malloc(basePlainLen);
    ASSERT_TRUE(basePlain != NULL);
    ASSERT_EQ(HITLS_SESS_Encode(serverSess, basePlain, basePlainLen, &usedLen), HITLS_SUCCESS);
    ASSERT_EQ(usedLen, basePlainLen);

    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    /* Cases: -1 = normal X.509 control (no 0x010F); 1 = standalone; 2 = landmark; 0 & 3 = illegal mode values. */
    const int32_t caseModes[] = {-1, 1, 2, 0, 3};
    for (uint32_t i = 0; i < sizeof(caseModes) / sizeof(caseModes[0]); i++) {
        int32_t mode = caseModes[i];
        bool hasTlv = (mode >= 0);
        uint32_t casePlainLen = hasTlv ? (basePlainLen + TEST_SESS_MTC_TLV_LEN) : basePlainLen;
        casePlain = (uint8_t *)BSL_SAL_Malloc(casePlainLen);
        ASSERT_TRUE(casePlain != NULL);
        (void)memcpy(casePlain, basePlain, basePlainLen);
        if (hasTlv) {
            uint8_t modeByte = (uint8_t)mode;
            ASSERT_EQ(AppendRawTlv(casePlain, basePlainLen, casePlainLen,
                TEST_SESS_OBJ_MTC_MODE, 1u, &modeByte, 1u), casePlainLen);
        }

        uint32_t ticketLen = 0;
        ASSERT_EQ(EncryptPlaintextAsTicket(ticketKey, (uint8_t)(0x40u + i * 0x10u),
            casePlain, casePlainLen, &ticketBuf, &ticketLen), HITLS_SUCCESS);

#ifdef HITLS_TLS_MTC
        bool expectResume = (mode == -1 || mode == 1 || mode == 2);
#else
        bool expectResume = (mode == -1);
#endif
        bool isTicketExpect = false;
        TestErrClear();
        ASSERT_EQ(SESSMGR_DecryptSessionTicket(NULL, NULL, sCfg->sessMgr, &decSess,
            ticketBuf, ticketLen, &isTicketExpect), HITLS_SUCCESS);
        ASSERT_EQ(decSess != NULL, expectResume);
#ifdef HITLS_TLS_MTC
        if (decSess != NULL) {
            uint8_t expectMode = (mode == 2) ? SESS_MTC_MODE_LANDMARK :
                ((mode == 1) ? SESS_MTC_MODE_STANDALONE : SESS_MTC_MODE_X509);
            ASSERT_EQ(decSess->mtcMode, expectMode);
        }
#endif
        HITLS_SESS_Free(decSess);
        decSess = NULL;
        TestErrClear();

        testClientSess = SESS_Copy(clientSess);
        ASSERT_TRUE(testClientSess != NULL);
        ASSERT_EQ(SESS_SetTicket(testClientSess, ticketBuf, ticketLen), HITLS_SUCCESS);
#ifdef HITLS_TLS_MTC
        if (mode == 1 || mode == 2) {
            testClientSess->mtcMode = (mode == 2) ? SESS_MTC_MODE_LANDMARK : SESS_MTC_MODE_STANDALONE;
        }
#endif

        client = FRAME_CreateLink(cCfg, BSL_UIO_TCP);
        server = FRAME_CreateLink(sCfg, BSL_UIO_TCP);
        ASSERT_TRUE(client != NULL && server != NULL);
        ASSERT_EQ(HITLS_SetSession(client->ssl, testClientSess), HITLS_SUCCESS);
        ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

        bool reusedC = !expectResume;
        bool reusedS = !expectResume;
        ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &reusedC), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_IsSessionReused(server->ssl, &reusedS), HITLS_SUCCESS);
        ASSERT_EQ(reusedC, expectResume);
        ASSERT_EQ(reusedS, expectResume);

        HITLS_ERROR verifyRes = HITLS_INTERNAL_EXCEPTION;
        ASSERT_EQ(HITLS_GetVerifyResult(client->ssl, &verifyRes), HITLS_SUCCESS);
        ASSERT_EQ((int32_t)verifyRes, HITLS_SUCCESS);

#ifdef HITLS_TLS_MTC
        bool useMtc = false;
        bool useLandmark = false;
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, expectResume && (mode == 1 || mode == 2));
        ASSERT_EQ(useLandmark, expectResume && (mode == 2));
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(client->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, expectResume && (mode == 1 || mode == 2));
        ASSERT_EQ(useLandmark, false);

        /* Runtime isMtcSupport == false in an ON build MUST reject MTC ticket reuse (both server & client). */
        if (mode == 1 || mode == 2) {
            FRAME_FreeLink(client);
            FRAME_FreeLink(server);
            client = FRAME_CreateLink(cCfg, BSL_UIO_TCP);
            server = FRAME_CreateLink(sCfgMtcOff, BSL_UIO_TCP);
            ASSERT_TRUE(client != NULL && server != NULL);
            ASSERT_EQ(HITLS_SetSession(client->ssl, testClientSess), HITLS_SUCCESS);
            ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &reusedC), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_IsSessionReused(server->ssl, &reusedS), HITLS_SUCCESS);
            ASSERT_TRUE(!reusedC && !reusedS);
            ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
            ASSERT_TRUE(!useMtc && !useLandmark);
            ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(client->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
            ASSERT_TRUE(!useMtc && !useLandmark);

            FRAME_FreeLink(client);
            FRAME_FreeLink(server);
            client = FRAME_CreateLink(cCfgMtcOff, BSL_UIO_TCP);
            server = FRAME_CreateLink(sCfg, BSL_UIO_TCP);
            ASSERT_TRUE(client != NULL && server != NULL);
            ASSERT_EQ(HITLS_SetSession(client->ssl, testClientSess), HITLS_SUCCESS);
            ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &reusedC), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_IsSessionReused(server->ssl, &reusedS), HITLS_SUCCESS);
            ASSERT_TRUE(!reusedC && !reusedS);
            ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
            ASSERT_TRUE(!useMtc && !useLandmark);
            ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(client->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
            ASSERT_TRUE(!useMtc && !useLandmark);
        }
#endif

        FRAME_FreeLink(client);
        FRAME_FreeLink(server);
        client = NULL;
        server = NULL;
        HITLS_SESS_Free(testClientSess);
        testClientSess = NULL;
        BSL_SAL_FREE(ticketBuf);
        BSL_SAL_FREE(casePlain);
    }

EXIT:
    BSL_SAL_FREE(ticketBuf);
    BSL_SAL_FREE(casePlain);
    BSL_SAL_FREE(basePlain);
    HITLS_SESS_Free(decSess);
    HITLS_SESS_Free(testClientSess);
    HITLS_SESS_Free(clientSess);
    HITLS_SESS_Free(serverSess);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(sCfg);
#ifdef HITLS_TLS_MTC
    HITLS_CFG_FreeConfig(cCfgMtcOff);
    HITLS_CFG_FreeConfig(sCfgMtcOff);
#endif
}
/* END_CASE */

#ifdef HITLS_TLS_MTC
STUB_DEFINE_RET2(void *, BSL_SAL_Dump, const void *, uint32_t);
STUB_DEFINE_VOID1(CFG_CleanConfig, HITLS_Config *);
#ifdef HITLS_TLS_PROTO_DATAGRAM
STUB_DEFINE_RET1(int32_t, HS_ReassQueueInit, TLS_Ctx *);
#endif
#ifdef HITLS_TLS_FEATURE_PROVIDER
STUB_DEFINE_RET5(int32_t, HITLS_X509_Adapt_CertCtrl, HITLS_Config *, HITLS_CERT_X509 *,
    HITLS_CERT_CtrlCmd, void *, void *);
STUB_DEFINE_RET5(int32_t, HITLS_X509_Adapt_KeyCtrl, HITLS_Config *, HITLS_CERT_Key *,
    HITLS_CERT_CtrlCmd, void *, void *);
STUB_DEFINE_RET5(int32_t, HITLS_X509_Adapt_StoreCtrl, HITLS_Config *, HITLS_CERT_Store *,
    HITLS_CERT_CtrlCmd, void *, void *);
#endif

static const void *g_mtcStubDumpTargetPtr = NULL;
static uint32_t g_mtcStubDumpTargetSize = 0u;
static const void *g_mtcStubDumpServerNamePtr = NULL;
static bool g_mtcStubDumpFailActive = false;
static bool g_mtcStubDumpSawServerName = false;
static uint32_t g_mtcStubDumpFailHits = 0u;
static bool g_mtcStubDumpChildCopyDone = false;
static void *g_mtcStubDumpChildCopyPtr = NULL;
static uint32_t g_mtcStubCleanChildCopyHits = 0u;
static uint32_t g_mtcStubCleanParentHits = 0u;

static void MtcResetCopyFaultState(const void *targetPtr, uint32_t targetSize, const void *serverNamePtr)
{
    g_mtcStubDumpTargetPtr = targetPtr;
    g_mtcStubDumpTargetSize = targetSize;
    g_mtcStubDumpServerNamePtr = serverNamePtr;
    g_mtcStubDumpFailActive = false;
    g_mtcStubDumpSawServerName = false;
    g_mtcStubDumpFailHits = 0u;
    g_mtcStubDumpChildCopyDone = false;
    g_mtcStubDumpChildCopyPtr = NULL;
    g_mtcStubCleanChildCopyHits = 0u;
    g_mtcStubCleanParentHits = 0u;
}

static void *STUB_MtcBslSalDumpObs(const void *src, uint32_t size)
{
    real_BSL_SAL_Dump_func_t realDump = get_real_BSL_SAL_Dump();
    if (realDump == NULL || src == NULL || size == 0u) {
        return NULL;
    }
    if (g_mtcStubDumpServerNamePtr != NULL && src == g_mtcStubDumpServerNamePtr) {
        g_mtcStubDumpSawServerName = true;
    }
    if (g_mtcStubDumpTargetPtr != NULL && src == g_mtcStubDumpTargetPtr && size == g_mtcStubDumpTargetSize) {
        if (g_mtcStubDumpFailActive) {
            g_mtcStubDumpFailHits++;
            return NULL;
        }
        void *copy = realDump(src, size);
        if (copy != NULL) {
            g_mtcStubDumpChildCopyPtr = copy;
            g_mtcStubDumpChildCopyDone = true;
        }
        return copy;
    }
    return realDump(src, size);
}

static void STUB_MtcCfgCleanConfigObs(HITLS_Config *cfg)
{
    real_CFG_CleanConfig_func_t realClean = get_real_CFG_CleanConfig();
    bool hadChildCopy = (cfg != NULL && g_mtcStubDumpChildCopyPtr != NULL &&
        cfg->requestedTrustAnchorIds == g_mtcStubDumpChildCopyPtr);
    if (cfg != NULL && g_mtcStubDumpTargetPtr != NULL &&
        cfg->requestedTrustAnchorIds == g_mtcStubDumpTargetPtr) {
        g_mtcStubCleanParentHits++;
    }
    if (realClean != NULL) {
        realClean(cfg);
    }
    if (hadChildCopy && cfg->requestedTrustAnchorIds == NULL && cfg->requestedTrustAnchorIdsLen == 0u) {
        g_mtcStubCleanChildCopyHits++;
    }
}

#ifdef HITLS_TLS_PROTO_DATAGRAM
static bool g_mtcStubReassShouldFail = false;
static uint32_t g_mtcStubReassFailHits = 0u;
static uint32_t g_mtcStubReassPassHits = 0u;
static bool g_mtcStubReassSawChildCopy = false;

static int32_t STUB_MtcHsReassQueueInitObs(TLS_Ctx *ctx)
{
    if (ctx != NULL && g_mtcStubDumpChildCopyPtr != NULL &&
        ctx->config.tlsConfig.requestedTrustAnchorIds == g_mtcStubDumpChildCopyPtr &&
        ctx->config.tlsConfig.requestedTrustAnchorIds != g_mtcStubDumpTargetPtr &&
        ctx->config.tlsConfig.requestedTrustAnchorIdsLen == g_mtcStubDumpTargetSize) {
        g_mtcStubReassSawChildCopy = true;
    }
    if (g_mtcStubReassShouldFail) {
        g_mtcStubReassFailHits++;
        return HITLS_MEMALLOC_FAIL;
    }
    real_HS_ReassQueueInit_func_t realInit = get_real_HS_ReassQueueInit();
    if (realInit == NULL) {
        return HITLS_MEMALLOC_FAIL;
    }
    int32_t ret = realInit(ctx);
    if (ret == HITLS_SUCCESS) {
        g_mtcStubReassPassHits++;
    }
    return ret;
}
#endif

#ifdef HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES
static bool g_mtcStubListNewFailAtPeerInfo = false;
static uint32_t g_mtcStubListNewFailHits = 0u;
static uint32_t g_mtcStubListNewPassthroughHits = 0u;

static BslList *STUB_MtcBslListNewObs(int32_t dataSize)
{
    bool afterDumpAndReass = g_mtcStubDumpChildCopyDone;
#ifdef HITLS_TLS_PROTO_DATAGRAM
    afterDumpAndReass = afterDumpAndReass && (g_mtcStubReassPassHits > 0u);
#endif
    if (g_mtcStubListNewFailAtPeerInfo && afterDumpAndReass &&
        dataSize == (int32_t)sizeof(HITLS_TrustedCANode *)) {
        g_mtcStubListNewFailHits++;
        return NULL;
    }
    g_mtcStubListNewPassthroughHits++;
    real_BSL_LIST_New_func_t realListNew = get_real_BSL_LIST_New();
    return (realListNew != NULL) ? realListNew(dataSize) : NULL;
}
#endif

static const void *g_mockOpaqueCertPtr = NULL;
static int32_t g_mockCertCtrlMode = 0;
static uint32_t g_mockCertCtrlCalls = 0u;
static uint32_t g_mockStoreCtrlCalls = 0u;

static int32_t MockMtcAdaptCertCtrl(HITLS_Config *config, HITLS_CERT_X509 *cert,
    HITLS_CERT_CtrlCmd cmd, void *input, void *output)
{
    (void)config;
    (void)input;
    if (cert != g_mockOpaqueCertPtr) {
        return HITLS_CERT_SELF_ADAPT_ERR;
    }
    g_mockCertCtrlCalls++;
    if (cmd == CERT_CTRL_GET_SIGN_ALGO) {
        if (g_mockCertCtrlMode == 1) {
            BSL_ERR_PUSH_ERROR(HITLS_CERT_SELF_ADAPT_ERR);
            return HITLS_CERT_SELF_ADAPT_ERR;
        }
        if (g_mockCertCtrlMode == 2 && output != NULL) {
            *(HITLS_SignHashAlgo *)output = CERT_SIG_SCHEME_MTC;
            return HITLS_SUCCESS;
        }
    }
    if (cmd == CERT_CTRL_GET_PUB_KEY) {
        return HITLS_CERT_CTRL_ERR_GET_PUB_KEY;
    }
    return HITLS_CERT_SELF_ADAPT_ERR;
}

static const void *g_probeFailTargetCert = NULL;
static const void *g_probeFailTargetKey = NULL;
static uint32_t g_probeFailCertHits = 0u;
static uint32_t g_probeFailKeyHits = 0u;
#ifndef HITLS_TLS_FEATURE_PROVIDER
static CERT_CertCtrlCallBack g_probeRealCertCtrl = NULL;
static CERT_KeyCtrlCallBack g_probeRealKeyCtrl = NULL;
#endif

static int32_t MockMtcProbeFailCertCtrl(HITLS_Config *config, HITLS_CERT_X509 *cert,
    HITLS_CERT_CtrlCmd cmd, void *input, void *output)
{
    if (g_probeFailTargetCert != NULL && cert == g_probeFailTargetCert && cmd == CERT_CTRL_GET_PUB_KEY) {
        g_probeFailCertHits++;
        BSL_ERR_PUSH_ERROR(HITLS_CERT_SELF_ADAPT_ERR);
        return HITLS_CERT_CTRL_ERR_GET_PUB_KEY;
    }
#ifdef HITLS_TLS_FEATURE_PROVIDER
    real_HITLS_X509_Adapt_CertCtrl_func_t realFn = get_real_HITLS_X509_Adapt_CertCtrl();
    return (realFn != NULL) ? realFn(config, cert, cmd, input, output) : HITLS_CERT_SELF_ADAPT_ERR;
#else
    return (g_probeRealCertCtrl != NULL) ? g_probeRealCertCtrl(config, cert, cmd, input, output) :
        HITLS_CERT_SELF_ADAPT_ERR;
#endif
}

static int32_t MockMtcProbeFailKeyCtrl(HITLS_Config *config, HITLS_CERT_Key *key,
    HITLS_CERT_CtrlCmd cmd, void *input, void *output)
{
    if (g_probeFailTargetKey != NULL && key == g_probeFailTargetKey && cmd == CERT_KEY_CTRL_GET_SECBITS) {
        g_probeFailKeyHits++;
        BSL_ERR_PUSH_ERROR(HITLS_CERT_SELF_ADAPT_ERR);
        return HITLS_CERT_SELF_ADAPT_ERR;
    }
#ifdef HITLS_TLS_FEATURE_PROVIDER
    real_HITLS_X509_Adapt_KeyCtrl_func_t realFn = get_real_HITLS_X509_Adapt_KeyCtrl();
    return (realFn != NULL) ? realFn(config, key, cmd, input, output) : HITLS_CERT_SELF_ADAPT_ERR;
#else
    return (g_probeRealKeyCtrl != NULL) ? g_probeRealKeyCtrl(config, key, cmd, input, output) :
        HITLS_CERT_SELF_ADAPT_ERR;
#endif
}

static int32_t MockMtcAdaptStoreCtrl(HITLS_Config *config, HITLS_CERT_Store *store,
    HITLS_CERT_CtrlCmd cmd, void *input, void *output)
{
    (void)config;
    (void)store;
    (void)input;
    (void)output;
    if (cmd == CERT_STORE_CTRL_SET_MTC_TRUST_STORE) {
        g_mockStoreCtrlCalls++;
        return HITLS_CERT_SELF_ADAPT_ERR;
    }
    return HITLS_CERT_SELF_ADAPT_ERR;
}

#if !defined(HITLS_TLS_FEATURE_SECURITY) && !defined(HITLS_TLS_FEATURE_PROVIDER)
static int32_t MockMtcCheckPrivateKeyFail(const HITLS_Config *config, HITLS_CERT_X509 *cert, HITLS_CERT_Key *key)
{
    (void)config;
    (void)cert;
    (void)key;
    return HITLS_CERT_SELF_ADAPT_ERR;
}
#endif

typedef struct {
    uint32_t count;
    ALERT_Level level;
    ALERT_Description desc;
} MtcAlertCapture;

static MtcAlertCapture g_mtcAlertCap = {0};

static void MtcCaptureAlertCb(const TLS_Ctx *ctx, ALERT_Level level, ALERT_Description description)
{
    (void)ctx;
    g_mtcAlertCap.count++;
    g_mtcAlertCap.level = level;
    g_mtcAlertCap.desc = description;
}

#ifdef HITLS_TLS_FEATURE_INDICATOR
typedef struct {
    bool sawCertMsg;
    bool sawTrustAnchorsMatchMarker;
} MtcCertExtObserver;

static void MtcCertExtMsgCb(int32_t writePoint, int32_t tlsVersion, int32_t contentType,
    const void *msg, uint32_t msgLen, HITLS_Ctx *ctx, void *arg)
{
    (void)tlsVersion;
    (void)ctx;
    MtcCertExtObserver *obs = (MtcCertExtObserver *)arg;
    const uint8_t *data = (const uint8_t *)msg;
    if (obs == NULL || data == NULL || writePoint != 0 || contentType != REC_TYPE_HANDSHAKE ||
        msgLen < 4u || data[0] != CERTIFICATE) {
        return;
    }
    uint32_t off = 4u;
    if (off >= msgLen) {
        return;
    }
    uint8_t reqCtxLen = data[off++];
    if (reqCtxLen > msgLen - off) {
        return;
    }
    off += reqCtxLen;
    if (msgLen - off < 3u) {
        return;
    }
    uint32_t listLen = BSL_ByteToUint24(&data[off]);
    off += 3u;
    if (listLen > msgLen - off) {
        return;
    }
    obs->sawCertMsg = true;
    uint32_t listEnd = off + listLen;
    if (listEnd - off < 3u) {
        return;
    }
    uint32_t certLen = BSL_ByteToUint24(&data[off]);
    off += 3u;
    if (certLen > listEnd - off) {
        return;
    }
    off += certLen;
    if (listEnd - off < 2u) {
        return;
    }
    uint16_t extTotalLen = BSL_ByteToUint16(&data[off]);
    off += 2u;
    if (extTotalLen > listEnd - off) {
        return;
    }
    uint32_t extEnd = off + extTotalLen;
    while (off + 4u <= extEnd) {
        uint16_t extType = BSL_ByteToUint16(&data[off]);
        uint16_t extLen = BSL_ByteToUint16(&data[off + 2u]);
        off += 4u;
        if (extLen > extEnd - off) {
            return;
        }
        if (extType == HS_EX_TYPE_TRUST_ANCHORS && extLen == 0u) {
            obs->sawTrustAnchorsMatchMarker = true;
        }
        off += extLen;
    }
}
#endif /* HITLS_TLS_FEATURE_INDICATOR */

static uint32_t MtcAppendTaExt(uint8_t *dst, uint32_t off, uint32_t cap,
    const uint8_t *extBody, uint32_t extBodyLen)
{
    if (off + 4u + extBodyLen > cap) {
        return 0u;
    }
    BSL_Uint16ToByte(HS_EX_TYPE_TRUST_ANCHORS, &dst[off]);
    BSL_Uint16ToByte((uint16_t)extBodyLen, &dst[off + 2u]);
    if (extBodyLen > 0u && extBody != NULL) {
        (void)memcpy(&dst[off + 4u], extBody, extBodyLen);
    }
    return off + 4u + extBodyLen;
}

static bool MtcBuildPemWithProps(const uint8_t *certPem, uint32_t certPemLen,
    const uint8_t *propsWire, uint32_t propsWireLen, uint8_t **outBuf, uint32_t *outLen)
{
    static const char kPropHdr[] = "-----BEGIN CERTIFICATE PROPERTIES-----\n";
    static const char kPropFtr[] = "\n-----END CERTIFICATE PROPERTIES-----\n";
    uint32_t b64Cap = ((propsWireLen + 2u) / 3u) * 4u + 16u;
    char *b64 = (char *)BSL_SAL_Malloc(b64Cap);
    if (b64 == NULL) {
        return false;
    }
    uint32_t b64Len = b64Cap;
    if (BSL_BASE64_Encode(propsWire, propsWireLen, b64, &b64Len) != BSL_SUCCESS) {
        BSL_SAL_FREE(b64);
        return false;
    }
    uint32_t hdrLen = (uint32_t)strlen(kPropHdr);
    uint32_t ftrLen = (uint32_t)strlen(kPropFtr);
    uint32_t totalLen = hdrLen + b64Len + ftrLen + certPemLen;
    uint8_t *buf = (uint8_t *)BSL_SAL_Malloc(totalLen + 1u);
    if (buf == NULL) {
        BSL_SAL_FREE(b64);
        return false;
    }
    uint32_t off = 0u;
    (void)memcpy(buf + off, kPropHdr, hdrLen);
    off += hdrLen;
    (void)memcpy(buf + off, b64, b64Len);
    off += b64Len;
    (void)memcpy(buf + off, kPropFtr, ftrLen);
    off += ftrLen;
    (void)memcpy(buf + off, certPem, certPemLen);
    off += certPemLen;
    buf[off] = '\0';
    BSL_SAL_FREE(b64);
    *outBuf = buf;
    *outLen = off;
    return true;
}
#endif /* HITLS_TLS_MTC */

/** @
* @test     SDV_TLS13_MTC_CONFIG_COPY_FAIL_CLEANUP_TC001
* @title    Verify C09 requestedTrustAnchorIds deep-copy failure cleanup and parent config lifetime isolation.
* @precon   nan
* @brief    1. Exercise repeated set/replace/clear cycles on HITLS_Config and HITLS_Ctx.
*           2. Inject allocation failure in MtcCfgDeepCopy (BSL_SAL_Dump) during HITLS_New and verify DumpConfig
*              cleans previously copied fields cleanly without touching parent cfg.
*           3. Inject failures in HS_ReassQueueInit and PeerInfoInit (BSL_LIST_New) after DumpConfig succeeds in
*              HITLS_New, verifying HITLS_Free releases only the child copy while parent requestedTrustAnchorIds
*              stays intact and subsequent HITLS_New succeeds with an independent deep copy.
* @expect   All failure paths return NULL cleanly with zero leaks, zero double-frees, and intact parent config.
@ */
/* BEGIN_CASE */
void SDV_TLS13_MTC_CONFIG_COPY_FAIL_CLEANUP_TC001(void)
{
#ifndef HITLS_TLS_MTC
    SKIP_TEST();
#else
    HITLS_Config *cfg = NULL;
    HITLS_Ctx *ctx = NULL;
    static const uint8_t reqA[] = {0x06, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
    static const uint8_t reqB[] = {
        0x06, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03,
        0x09, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2a
    };
    static const uint8_t emptySentinel[1] = {0};

    FRAME_Init();
    cfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(cfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cfg, true), HITLS_SUCCESS);
#ifdef HITLS_TLS_FEATURE_SNI
    static const char kSniHost[] = "mtc-copy-cleanup.example.test";
    ASSERT_EQ(HITLS_CFG_SetServerName(cfg, (uint8_t *)(uintptr_t)kSniHost,
        (uint32_t)strlen(kSniHost)), HITLS_SUCCESS);
    const void *parentSniPtr = cfg->serverName;
#else
    const void *parentSniPtr = NULL;
#endif
    int baseRefCount = cfg->references.count;

    /* 1. Repeated set / replace / empty / clear cycles on cfg */
    for (int i = 0; i < 3; i++) {
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, reqA, sizeof(reqA)), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, reqB, sizeof(reqB)), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, emptySentinel, 0), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, NULL, 0), HITLS_SUCCESS);
    }
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, reqB, sizeof(reqB)), HITLS_SUCCESS);
    const uint8_t *parentPtr = cfg->requestedTrustAnchorIds;
    ASSERT_TRUE(parentPtr != NULL);

    /* 2. Inject failure precisely in MtcCfgDeepCopy (matching exact parent pointer + length) after earlier
     *    BasicConfigDeepCopy steps (including ServerNameDeepCopy) succeeded. */
    MtcResetCopyFaultState(parentPtr, (uint32_t)sizeof(reqB), parentSniPtr);
    g_mtcStubDumpFailActive = true;
    STUB_REPLACE(BSL_SAL_Dump, STUB_MtcBslSalDumpObs);
    STUB_REPLACE(CFG_CleanConfig, STUB_MtcCfgCleanConfigObs);
    ctx = HITLS_New(cfg);
    STUB_RESTORE(CFG_CleanConfig);
    STUB_RESTORE(BSL_SAL_Dump);
    ASSERT_TRUE(ctx == NULL);
#ifdef HITLS_TLS_FEATURE_SNI
    ASSERT_EQ(g_mtcStubDumpSawServerName, true);
#endif
    ASSERT_EQ(g_mtcStubDumpFailHits, 1u);
    ASSERT_EQ(g_mtcStubDumpChildCopyDone, false);
    ASSERT_EQ(g_mtcStubCleanParentHits, 0u);
    ASSERT_EQ(cfg->references.count, baseRefCount);
    ASSERT_TRUE(cfg->requestedTrustAnchorIds == parentPtr);
    ASSERT_EQ(cfg->requestedTrustAnchorIdsLen, (uint32_t)sizeof(reqB));
    ASSERT_EQ(memcmp(cfg->requestedTrustAnchorIds, reqB, sizeof(reqB)), 0);

    /* 3. Inject failure in HS_ReassQueueInit AFTER DumpConfig + MtcCfgDeepCopy succeeded; verify child copy
     *    was created, seen in HS_ReassQueueInit, and freed by HITLS_Free -> CFG_CleanConfig without touching parent. */
#ifdef HITLS_TLS_PROTO_DATAGRAM
    MtcResetCopyFaultState(parentPtr, (uint32_t)sizeof(reqB), parentSniPtr);
    g_mtcStubReassShouldFail = true;
    g_mtcStubReassFailHits = 0u;
    g_mtcStubReassPassHits = 0u;
    g_mtcStubReassSawChildCopy = false;
    STUB_REPLACE(BSL_SAL_Dump, STUB_MtcBslSalDumpObs);
    STUB_REPLACE(CFG_CleanConfig, STUB_MtcCfgCleanConfigObs);
    STUB_REPLACE(HS_ReassQueueInit, STUB_MtcHsReassQueueInitObs);
    ctx = HITLS_New(cfg);
    STUB_RESTORE(HS_ReassQueueInit);
    STUB_RESTORE(CFG_CleanConfig);
    STUB_RESTORE(BSL_SAL_Dump);
    ASSERT_TRUE(ctx == NULL);
    ASSERT_EQ(g_mtcStubDumpChildCopyDone, true);
    ASSERT_TRUE(g_mtcStubDumpChildCopyPtr != NULL && g_mtcStubDumpChildCopyPtr != parentPtr);
    ASSERT_EQ(g_mtcStubReassFailHits, 1u);
    ASSERT_EQ(g_mtcStubReassSawChildCopy, true);
    ASSERT_EQ(g_mtcStubCleanChildCopyHits, 1u);
    ASSERT_EQ(g_mtcStubCleanParentHits, 0u);
    ASSERT_EQ(cfg->references.count, baseRefCount);
    ASSERT_TRUE(cfg->requestedTrustAnchorIds == parentPtr);
    ASSERT_EQ(cfg->requestedTrustAnchorIdsLen, (uint32_t)sizeof(reqB));
    ASSERT_EQ(memcmp(cfg->requestedTrustAnchorIds, reqB, sizeof(reqB)), 0);
#endif

    /* 4. Inject failure precisely in PeerInfoInit (BSL_LIST_New after DumpConfig + MtcCfgDeepCopy +
     *    HS_ReassQueueInit all succeeded); earlier BSL_LIST_New calls (e.g. CertMgrDeepCopy/StoreCtxDup)
     *    pass through to the real implementation. */
#ifdef HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES
    MtcResetCopyFaultState(parentPtr, (uint32_t)sizeof(reqB), parentSniPtr);
#ifdef HITLS_TLS_PROTO_DATAGRAM
    g_mtcStubReassShouldFail = false;
    g_mtcStubReassFailHits = 0u;
    g_mtcStubReassPassHits = 0u;
    g_mtcStubReassSawChildCopy = false;
#endif
    g_mtcStubListNewFailAtPeerInfo = true;
    g_mtcStubListNewFailHits = 0u;
    g_mtcStubListNewPassthroughHits = 0u;
    STUB_REPLACE(BSL_SAL_Dump, STUB_MtcBslSalDumpObs);
    STUB_REPLACE(CFG_CleanConfig, STUB_MtcCfgCleanConfigObs);
#ifdef HITLS_TLS_PROTO_DATAGRAM
    STUB_REPLACE(HS_ReassQueueInit, STUB_MtcHsReassQueueInitObs);
#endif
    STUB_REPLACE(BSL_LIST_New, STUB_MtcBslListNewObs);
    ctx = HITLS_New(cfg);
    STUB_RESTORE(BSL_LIST_New);
#ifdef HITLS_TLS_PROTO_DATAGRAM
    STUB_RESTORE(HS_ReassQueueInit);
#endif
    STUB_RESTORE(CFG_CleanConfig);
    STUB_RESTORE(BSL_SAL_Dump);
    g_mtcStubListNewFailAtPeerInfo = false;
    ASSERT_TRUE(ctx == NULL);
    ASSERT_TRUE(g_mtcStubListNewPassthroughHits > 0u);
    ASSERT_EQ(g_mtcStubDumpChildCopyDone, true);
    ASSERT_TRUE(g_mtcStubDumpChildCopyPtr != NULL && g_mtcStubDumpChildCopyPtr != parentPtr);
#ifdef HITLS_TLS_PROTO_DATAGRAM
    ASSERT_EQ(g_mtcStubReassPassHits, 1u);
    ASSERT_EQ(g_mtcStubReassSawChildCopy, true);
#endif
    ASSERT_EQ(g_mtcStubListNewFailHits, 1u);
    ASSERT_EQ(g_mtcStubCleanChildCopyHits, 1u);
    ASSERT_EQ(g_mtcStubCleanParentHits, 0u);
    ASSERT_EQ(cfg->references.count, baseRefCount);
    ASSERT_TRUE(cfg->requestedTrustAnchorIds == parentPtr);
    ASSERT_EQ(cfg->requestedTrustAnchorIdsLen, (uint32_t)sizeof(reqB));
    ASSERT_EQ(memcmp(cfg->requestedTrustAnchorIds, reqB, sizeof(reqB)), 0);
#endif

    /* 5. Normal HITLS_New produces an independent deep copy; ctx replace/clear/free leaves parent intact */
    ctx = HITLS_New(cfg);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(ctx->config.tlsConfig.hasRequestedTrustAnchors, true);
    ASSERT_EQ(ctx->config.tlsConfig.requestedTrustAnchorIdsLen, (uint32_t)sizeof(reqB));
    ASSERT_TRUE(ctx->config.tlsConfig.requestedTrustAnchorIds != NULL);
    ASSERT_TRUE(ctx->config.tlsConfig.requestedTrustAnchorIds != cfg->requestedTrustAnchorIds);
    ASSERT_EQ(memcmp(ctx->config.tlsConfig.requestedTrustAnchorIds, reqB, sizeof(reqB)), 0);

    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, reqA, sizeof(reqA)), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(ctx, NULL, 0), HITLS_SUCCESS);
    HITLS_Free(ctx);
    ctx = NULL;

    ASSERT_EQ(cfg->references.count, baseRefCount);
    ASSERT_TRUE(cfg->requestedTrustAnchorIds == parentPtr);
    ASSERT_EQ(cfg->requestedTrustAnchorIdsLen, (uint32_t)sizeof(reqB));
    ASSERT_EQ(memcmp(cfg->requestedTrustAnchorIds, reqB, sizeof(reqB)), 0);

EXIT:
    STUB_RESTORE(BSL_SAL_Dump);
    STUB_RESTORE(CFG_CleanConfig);
    MtcResetCopyFaultState(NULL, 0u, NULL);
#ifdef HITLS_TLS_PROTO_DATAGRAM
    STUB_RESTORE(HS_ReassQueueInit);
    g_mtcStubReassShouldFail = false;
#endif
#ifdef HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES
    STUB_RESTORE(BSL_LIST_New);
    g_mtcStubListNewFailAtPeerInfo = false;
#endif
    HITLS_Free(ctx);
    HITLS_CFG_FreeConfig(cfg);
#endif
}
/* END_CASE */

/** @
* @test     SDV_TLS13_MTC_C11_CHAIN_AND_C12_ADAPT_TC001
* @title    Verify C11 MTC chain isolation (send extraChain/chainStore + recv extra cert drop) and C12 adapter boundary.
* @precon   nan
* @brief    1. C11 send: configure server with X.509 + standalone/landmark MTC + extraChain (RSA intermediate) +
*              chainStore (P-521 intermediate) + needCheckChainSigAlg=true while client offers only ECDSA-P256.
*              Verify MTC landmark & standalone negotiate leaf-only (peer chain count == 1), whereas X.509 fallback
*              enforces extraChain sigalg checks until extraChain is cleared.
*           2. C11 recv: parse a 2-cert CERT_Item chain [mtcLeaf, extraUntrustedCert] via SAL_CERT_ParseCertChain and
*              verify via SAL_CERT_VerifyCertChain with KEEP_CERT_CHAIN enabled; confirm both peerCert->chain and
*              PKI GET_CERT_CHAIN contain ONLY the 1 verified MTC leaf.
*           3. C12 adapter boundary: verify certMgrCtx==NULL handling, third-party mock certCtrl returning error +
*              pushing sentinel error produces false with ZERO error-stack noise, mock certCtrl returning
*              CERT_SIG_SCHEME_MTC works on a tiny opaque non-X509 handle without unsafe casts, and mock certStoreCtrl
*              (plus NULL certStoreCtrl in non-provider builds) rejects CERT_STORE_CTRL_SET_MTC_TRUST_STORE cleanly.
* @expect   C11 send/recv chain isolation and C12 adapter boundary checks all pass cleanly.
@ */
/* BEGIN_CASE */
void SDV_TLS13_MTC_C11_CHAIN_AND_C12_ADAPT_TC001(void)
{
#ifndef HITLS_TLS_MTC
    SKIP_TEST();
#else
    HITLS_Config *sCfg = NULL;
    HITLS_Config *cCfg = NULL;
    HITLS_Config *rxCfg = NULL;
    HITLS_Config *c12Cfg = NULL;
    HITLS_Ctx *rxCtx = NULL;
    HITLS_Ctx *c12Ctx = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_CERT_X509 *rsaInter = NULL;
    HITLS_CERT_X509 *ecdsaInter = NULL;
    HITLS_X509_StoreCtx *chainStore = NULL;
    HITLS_X509_Cert *mtcLeaf = NULL;
    CRYPT_EAL_PkeyCtx *mtcLeafKey = NULL;
    HITLS_MTC_TrustStore *mtcStore = NULL;
    BSL_Buffer leafDer = {0};
    uint8_t *extraDer = NULL;
    uint32_t extraDerLen = 0u;
    CERT_Pair *parsedPair = NULL;
    CERT_MgrCtx *savedNullMgr = NULL;
#ifndef HITLS_TLS_FEATURE_PROVIDER
    CERT_CertCtrlCallBack origCertCtrl = NULL;
    CERT_StoreCtrlCallBack origCfgStoreCtrl = NULL;
    CERT_StoreCtrlCallBack origCtxStoreCtrl = NULL;
#ifndef HITLS_TLS_FEATURE_SECURITY
    CERT_CheckPrivateKeyCallBack origCheckPrivKey = NULL;
#endif
#endif

    FRAME_Init();

    /* 1. C11 send-side isolation: extraChain + chainStore + needCheckChainSigAlg=true */
    sCfg = HITLS_CFG_NewTLS13Config();
    cCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL && cCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetChainSigAlgCheck(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadCertFile(sCfg, MTC_TEST_CERT_DIR "x509.crt", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadKeyFile(sCfg, MTC_TEST_CERT_DIR "x509.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    HITLS_CERT_X509 *x509Leaf = HITLS_CFG_GetCertificate(sCfg);
    ASSERT_TRUE(x509Leaf != NULL);
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyFile(sCfg, HITLS_MTC_CERT_MODE_STANDALONE,
        MTC_TEST_CERT_DIR "standalone_mtc.pem", TLS_PARSE_FORMAT_PEM,
        MTC_TEST_CERT_DIR "mtc_server.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyFile(sCfg, HITLS_MTC_CERT_MODE_LANDMARK,
        MTC_TEST_CERT_DIR "landmark_mtc.pem", TLS_PARSE_FORMAT_PEM,
        MTC_TEST_CERT_DIR "mtc_server.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);

    rsaInter = HITLS_CFG_ParseCert(sCfg, (const uint8_t *)(DEFAULT_CERT_PATH RSA_SHA_CHAIN_PATH),
        (uint32_t)strlen(DEFAULT_CERT_PATH RSA_SHA_CHAIN_PATH), TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_ASN1);
    ASSERT_TRUE(rsaInter != NULL);
    ASSERT_EQ(HITLS_CFG_AddExtraChainCert(sCfg, rsaInter), HITLS_SUCCESS);
    rsaInter = NULL;

    chainStore = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(chainStore != NULL);
    ASSERT_EQ(HITLS_CFG_SetChainStore(sCfg, (HITLS_CERT_Store *)chainStore, false), HITLS_SUCCESS);
    chainStore = NULL;
    ecdsaInter = HITLS_CFG_ParseCert(sCfg, (const uint8_t *)(DEFAULT_CERT_PATH ECDSA_SHA_CHAIN_PATH),
        (uint32_t)strlen(DEFAULT_CERT_PATH ECDSA_SHA_CHAIN_PATH), TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_ASN1);
    ASSERT_TRUE(ecdsaInter != NULL);
    ASSERT_EQ(HITLS_CFG_AddCertToStore(sCfg, ecdsaInter, TLS_CERT_STORE_TYPE_CHAIN, true), HITLS_SUCCESS);
    SAL_CERT_X509Free(ecdsaInter);
    ecdsaInter = NULL;

    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetChainSigAlgCheck(cCfg, true), HITLS_SUCCESS);
    uint16_t onlyP256[] = {CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256};
    ASSERT_EQ(HITLS_CFG_SetSignature(cCfg, onlyP256, 1u), HITLS_SUCCESS);

    static const uint8_t lmReq[] = {0x09, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2a};
    static const uint8_t saReq[] = {0x06, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
    static const uint8_t emptySentinel[1] = {0};
    bool useMtc = false;
    bool useLandmark = false;

    /* Landmark & standalone MTC succeed leaf-only despite disallowed RSA/P-521 certs in extraChain & chainStore */
    for (int mode = 0; mode < 2; mode++) {
        client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
        server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
        ASSERT_TRUE(client != NULL && server != NULL);
        if (mode == 0) {
            ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, lmReq, sizeof(lmReq)), HITLS_SUCCESS);
        } else {
            ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, saReq, sizeof(saReq)), HITLS_SUCCESS);
        }
        ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, true);
        ASSERT_EQ(useLandmark, mode == 0);
        HITLS_CERT_Chain *peerChain = HITLS_GetPeerCertChain(client->ssl);
        ASSERT_TRUE(peerChain != NULL);
        ASSERT_EQ(BSL_LIST_COUNT(peerChain), 1);
        FRAME_FreeLink(client);
        FRAME_FreeLink(server);
        client = NULL;
        server = NULL;
    }

    /* Control: X.509 fallback enforces extraChain sigalg (fails with RSA intermediate, passes after clearing) */
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, emptySentinel, 0), HITLS_SUCCESS);
    ASSERT_NE(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    ASSERT_EQ(HITLS_CFG_ClearExtraChainCerts(sCfg), HITLS_SUCCESS);
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, emptySentinel, 0), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, false);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    /* 2. C11 recv-side isolation: 2-cert [mtcLeaf, extraUntrustedCert] drops extra cert in TLS & PKI chains */
    static const uint8_t caId[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
    uint8_t rootHash[64];
    uint32_t rootHashLen = sizeof(rootHash);
    ASSERT_TRUE(BuildVerifiableLandmarkMtcCert(CRYPT_ECC_NISTP256, CRYPT_MD_SHA256,
        caId, sizeof(caId), &mtcLeaf, &mtcLeafKey, rootHash, &rootHashLen));
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, mtcLeaf, &leafDer), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_SAL_ReadFile(DEFAULT_CERT_PATH ECDSA_SHA_CHAIN_PATH, &extraDer, &extraDerLen), BSL_SUCCESS);

    rxCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(rxCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(rxCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(rxCfg, false), HITLS_SUCCESS);
    mtcStore = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(mtcStore != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(mtcStore, caId, sizeof(caId), CRYPT_MD_SHA256, NULL, 0, 0),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(mtcStore, caId, sizeof(caId), 1u, 0, 1,
        rootHash, rootHashLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(rxCfg, mtcStore), HITLS_SUCCESS);
    HITLS_MTC_TrustStoreFree(mtcStore);
    mtcStore = NULL;

    rxCtx = HITLS_New(rxCfg);
    ASSERT_TRUE(rxCtx != NULL);
    rxCtx->isClient = true;
    rxCtx->negotiatedInfo.version = HITLS_VERSION_TLS13;
    HITLS_CERT_Store *vStore = HITLS_GetVerifyStore(rxCtx);
    if (vStore == NULL) {
        vStore = HITLS_GetCertStore(rxCtx);
    }
    ASSERT_TRUE(vStore != NULL);
    int32_t keepChain = 1;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl((HITLS_X509_StoreCtx *)vStore,
        HITLS_X509_STORECTX_SET_KEEP_CERT_CHAIN, &keepChain, sizeof(keepChain)), HITLS_PKI_SUCCESS);

    CERT_Item itemExtra = {.dataSize = extraDerLen, .data = extraDer, .next = NULL};
    CERT_Item itemLeaf = {.dataSize = leafDer.dataLen, .data = leafDer.data, .next = &itemExtra};
    ASSERT_EQ(SAL_CERT_ParseCertChain(rxCtx, &itemLeaf, &parsedPair), HITLS_SUCCESS);
    ASSERT_TRUE(parsedPair != NULL && parsedPair->cert != NULL && parsedPair->chain != NULL);
    ASSERT_EQ(BSL_LIST_COUNT(parsedPair->chain), 1);
    ASSERT_EQ(SAL_CERT_CheckChainSigAlg(rxCtx, parsedPair->cert, parsedPair->chain, onlyP256, 1u), HITLS_SUCCESS);
    ASSERT_EQ(SAL_CERT_CheckChainSigAlg(rxCtx, x509Leaf, NULL, onlyP256, 1u), HITLS_SUCCESS);
    ASSERT_EQ(SAL_CERT_CheckChainSigAlg(rxCtx, x509Leaf, parsedPair->chain, onlyP256, 1u),
        HITLS_CERT_ERR_CHAIN_SIG_ALG_MISMATCH);
    ASSERT_EQ(SAL_CERT_VerifyCertChain(rxCtx, parsedPair, false), HITLS_SUCCESS);

    HITLS_X509_List *verifiedChain = NULL;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl((HITLS_X509_StoreCtx *)vStore,
        HITLS_X509_STORECTX_GET_CERT_CHAIN, &verifiedChain, sizeof(verifiedChain)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(verifiedChain != NULL);
    ASSERT_EQ(BSL_LIST_COUNT(verifiedChain), 1);
    SAL_CERT_PairFree(rxCtx->config.tlsConfig.certMgrCtx, parsedPair);
    parsedPair = NULL;

    /* 3. C12 adapter boundary: NULL certMgrCtx, opaque handle via certCtrl, zero error-stack noise, storeCtrl */
    c12Cfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(c12Cfg != NULL);
    c12Ctx = HITLS_New(c12Cfg);
    ASSERT_TRUE(c12Ctx != NULL);

    typedef struct {
        uint32_t magic;
    } MockOpaqueHandle;
    MockOpaqueHandle opaqueCert = {0x5A5AA5A5u};
    MockOpaqueHandle opaqueKey = {0x12345678u};
    g_mockOpaqueCertPtr = &opaqueCert;

    /* 3a. NULL certMgrCtx safety */
    savedNullMgr = c12Cfg->certMgrCtx;
    c12Cfg->certMgrCtx = NULL;
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(c12Cfg, HITLS_MTC_CERT_MODE_STANDALONE,
        (HITLS_CERT_X509 *)&opaqueCert, (HITLS_CERT_Key *)&opaqueKey, NULL, 0, false), HITLS_UNREGISTERED_CALLBACK);
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(c12Cfg, NULL), HITLS_NULL_INPUT);
    c12Cfg->certMgrCtx = savedNullMgr;
    savedNullMgr = NULL;

    /* 3b. Mock certCtrl: unsupported adapter error + pushed sentinel MUST return false with ZERO error-stack noise */
#ifdef HITLS_TLS_FEATURE_PROVIDER
    STUB_REPLACE(HITLS_X509_Adapt_CertCtrl, MockMtcAdaptCertCtrl);
#else
    origCertCtrl = c12Cfg->certMgrCtx->method.certCtrl;
    /* NULL certCtrl returns false cleanly with only HITLS_MTC_ERR_NOT_MTC_CERT pushed */
    c12Cfg->certMgrCtx->method.certCtrl = NULL;
    TestErrClear();
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(c12Cfg, HITLS_MTC_CERT_MODE_STANDALONE,
        (HITLS_CERT_X509 *)&opaqueCert, (HITLS_CERT_Key *)&opaqueKey, NULL, 0, false), HITLS_MTC_ERR_NOT_MTC_CERT);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_MTC_ERR_NOT_MTC_CERT);
    ASSERT_TRUE(TestIsErrStackEmpty());
    c12Cfg->certMgrCtx->method.certCtrl = MockMtcAdaptCertCtrl;
#endif
    g_mockCertCtrlMode = 1;
    g_mockCertCtrlCalls = 0u;
    TestErrClear();
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(c12Cfg, HITLS_MTC_CERT_MODE_STANDALONE,
        (HITLS_CERT_X509 *)&opaqueCert, (HITLS_CERT_Key *)&opaqueKey, NULL, 0, false), HITLS_MTC_ERR_NOT_MTC_CERT);
    ASSERT_EQ(g_mockCertCtrlCalls, 1u);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_MTC_ERR_NOT_MTC_CERT);
    ASSERT_TRUE(TestIsErrStackEmpty());

    /* Prior error on the stack MUST be preserved while certCtrl's internal sentinel error is discarded */
    TestErrClear();
    BSL_ERR_PUSH_ERROR(HITLS_INVALID_INPUT);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(c12Cfg, HITLS_MTC_CERT_MODE_STANDALONE,
        (HITLS_CERT_X509 *)&opaqueCert, (HITLS_CERT_Key *)&opaqueKey, NULL, 0, false), HITLS_MTC_ERR_NOT_MTC_CERT);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_MTC_ERR_NOT_MTC_CERT);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_INVALID_INPUT);
    ASSERT_TRUE(TestIsErrStackEmpty());

    /* Caller's outer BSL_ERR_SetMark MUST NOT be consumed by SAL_CERT_IsMtcCertificate */
    TestErrClear();
    BSL_ERR_PUSH_ERROR(HITLS_INVALID_INPUT);
    ASSERT_EQ(BSL_ERR_SetMark(), BSL_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(c12Cfg, HITLS_MTC_CERT_MODE_STANDALONE,
        (HITLS_CERT_X509 *)&opaqueCert, (HITLS_CERT_Key *)&opaqueKey, NULL, 0, false), HITLS_MTC_ERR_NOT_MTC_CERT);
    ASSERT_EQ(BSL_ERR_PeekLastError(), HITLS_MTC_ERR_NOT_MTC_CERT);
    ASSERT_EQ(BSL_ERR_PopToMark(), BSL_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_INVALID_INPUT);
    ASSERT_TRUE(TestIsErrStackEmpty());

    /* 3c. Mock certCtrl returning CERT_SIG_SCHEME_MTC on opaque non-X509 handle advances past NOT_MTC_CERT
     *     and also preserves caller's outer BSL_ERR_SetMark */
    g_mockCertCtrlMode = 2;
    g_mockCertCtrlCalls = 0u;
    TestErrClear();
    BSL_ERR_PUSH_ERROR(HITLS_INVALID_INPUT);
    ASSERT_EQ(BSL_ERR_SetMark(), BSL_SUCCESS);
#ifdef HITLS_TLS_FEATURE_SECURITY
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(c12Cfg, HITLS_MTC_CERT_MODE_STANDALONE,
        (HITLS_CERT_X509 *)&opaqueCert, (HITLS_CERT_Key *)&opaqueKey, NULL, 0, false),
        HITLS_CERT_CTRL_ERR_GET_PUB_KEY);
    ASSERT_EQ(g_mockCertCtrlCalls, 2u);
#elif !defined(HITLS_TLS_FEATURE_PROVIDER)
    origCheckPrivKey = c12Cfg->certMgrCtx->method.checkPrivateKey;
    c12Cfg->certMgrCtx->method.checkPrivateKey = MockMtcCheckPrivateKeyFail;
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(c12Cfg, HITLS_MTC_CERT_MODE_STANDALONE,
        (HITLS_CERT_X509 *)&opaqueCert, (HITLS_CERT_Key *)&opaqueKey, NULL, 0, false),
        HITLS_CERT_SELF_ADAPT_ERR);
    ASSERT_EQ(g_mockCertCtrlCalls, 1u);
    c12Cfg->certMgrCtx->method.checkPrivateKey = origCheckPrivKey;
    origCheckPrivKey = NULL;
#endif
    ASSERT_EQ(BSL_ERR_PopToMark(), BSL_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_INVALID_INPUT);
    ASSERT_TRUE(TestIsErrStackEmpty());

#ifdef HITLS_TLS_FEATURE_PROVIDER
    STUB_RESTORE(HITLS_X509_Adapt_CertCtrl);
#else
    c12Cfg->certMgrCtx->method.certCtrl = origCertCtrl;
    origCertCtrl = NULL;
#endif

    /* 3d. CERT_STORE_CTRL_SET_MTC_TRUST_STORE unsupported adapter returns clear error on cfg and ctx */
    g_mockStoreCtrlCalls = 0u;
#ifdef HITLS_TLS_FEATURE_PROVIDER
    STUB_REPLACE(HITLS_X509_Adapt_StoreCtrl, MockMtcAdaptStoreCtrl);
#else
    origCfgStoreCtrl = c12Cfg->certMgrCtx->method.certStoreCtrl;
    origCtxStoreCtrl = c12Ctx->config.tlsConfig.certMgrCtx->method.certStoreCtrl;
    c12Cfg->certMgrCtx->method.certStoreCtrl = NULL;
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(c12Cfg, NULL), HITLS_UNREGISTERED_CALLBACK);
    c12Cfg->certMgrCtx->method.certStoreCtrl = MockMtcAdaptStoreCtrl;
    c12Ctx->config.tlsConfig.certMgrCtx->method.certStoreCtrl = MockMtcAdaptStoreCtrl;
#endif
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(c12Cfg, NULL), HITLS_CERT_SELF_ADAPT_ERR);
    ASSERT_EQ(HITLS_SetMtcTrustStore(c12Ctx, NULL), HITLS_CERT_SELF_ADAPT_ERR);
    ASSERT_EQ(g_mockStoreCtrlCalls, 2u);
#ifdef HITLS_TLS_FEATURE_PROVIDER
    STUB_RESTORE(HITLS_X509_Adapt_StoreCtrl);
#endif

    /* 3e. P2-02 silent probe error-stack & outer-mark preservation when landmark candidate fails
     *     CERT_CTRL_GET_PUB_KEY (or CERT_KEY_CTRL_GET_SECBITS) and standalone succeeds. */
    static const uint8_t reqBothLmAndSa[] = {
        0x09u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x02u, 0x01u, 0x2au,
        0x06u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u
    };
    int probeFailEnd = 1;
#ifdef HITLS_TLS_FEATURE_SECURITY
    probeFailEnd = 2;
#endif
    for (int faultKind = 0; faultKind < probeFailEnd; faultKind++) {
        client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
        server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
        ASSERT_TRUE(client != NULL && server != NULL);
        ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, reqBothLmAndSa, sizeof(reqBothLmAndSa)),
            HITLS_SUCCESS);
        CERT_Pair *srvLmPair = NULL;
        ASSERT_EQ(BSL_HASH_At(server->ssl->config.tlsConfig.certMgrCtx->certPairs,
            (uintptr_t)TLS_CERT_KEY_TYPE_MTC_LANDMARK, (uintptr_t *)&srvLmPair), HITLS_SUCCESS);
        ASSERT_TRUE(srvLmPair != NULL && srvLmPair->cert != NULL && srvLmPair->privateKey != NULL);

        g_probeFailTargetCert = (faultKind == 0) ? srvLmPair->cert : NULL;
        g_probeFailTargetKey = (faultKind == 1) ? srvLmPair->privateKey : NULL;
        g_probeFailCertHits = 0u;
        g_probeFailKeyHits = 0u;
#ifdef HITLS_TLS_FEATURE_PROVIDER
        if (faultKind == 0) {
            STUB_REPLACE(HITLS_X509_Adapt_CertCtrl, MockMtcProbeFailCertCtrl);
        } else {
            STUB_REPLACE(HITLS_X509_Adapt_KeyCtrl, MockMtcProbeFailKeyCtrl);
        }
#else
        if (faultKind == 0) {
            g_probeRealCertCtrl = server->ssl->config.tlsConfig.certMgrCtx->method.certCtrl;
            server->ssl->config.tlsConfig.certMgrCtx->method.certCtrl = MockMtcProbeFailCertCtrl;
        } else {
            g_probeRealKeyCtrl = server->ssl->config.tlsConfig.certMgrCtx->method.keyCtrl;
            server->ssl->config.tlsConfig.certMgrCtx->method.keyCtrl = MockMtcProbeFailKeyCtrl;
        }
#endif
        ASSERT_EQ(FRAME_CreateConnection(client, server, false, TRY_RECV_CLIENT_HELLO), HITLS_SUCCESS);
        TestErrClear();
        BSL_ERR_PUSH_ERROR(HITLS_INVALID_INPUT);
        ASSERT_EQ(BSL_ERR_SetMark(), BSL_SUCCESS);
        /* Drive server through ClientHello -> HS_SelectCertByInfo -> ProbeUsableMtcSlots -> ServerFlight
         * before client cert verify runs (cCfg uses VerifyNone, whose verify-fail pushes on the client). */
        int32_t accRet = HITLS_Accept(server->ssl);
        ASSERT_TRUE(accRet == HITLS_SUCCESS || accRet == HITLS_REC_NORMAL_RECV_BUF_EMPTY ||
            accRet == HITLS_REC_NORMAL_IO_BUSY);
#ifdef HITLS_TLS_FEATURE_PROVIDER
        STUB_RESTORE(HITLS_X509_Adapt_CertCtrl);
        STUB_RESTORE(HITLS_X509_Adapt_KeyCtrl);
#else
        if (faultKind == 0 && g_probeRealCertCtrl != NULL) {
            server->ssl->config.tlsConfig.certMgrCtx->method.certCtrl = g_probeRealCertCtrl;
            g_probeRealCertCtrl = NULL;
        } else if (faultKind == 1 && g_probeRealKeyCtrl != NULL) {
            server->ssl->config.tlsConfig.certMgrCtx->method.keyCtrl = g_probeRealKeyCtrl;
            g_probeRealKeyCtrl = NULL;
        }
#endif
        if (faultKind == 0) {
            ASSERT_TRUE(g_probeFailCertHits > 0u);
        } else {
            ASSERT_TRUE(g_probeFailKeyHits > 0u);
        }
        ASSERT_TRUE(server->ssl->negotiatedInfo.useMtc && !server->ssl->negotiatedInfo.useLandmark);
        /* Zero probe noise left on stack and caller's outer mark remains intact across server cert selection */
        ASSERT_EQ(BSL_ERR_PeekLastError(), HITLS_INVALID_INPUT);
        BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_SELECT_CERTIFICATE);
        ASSERT_EQ(BSL_ERR_PopToMark(), BSL_SUCCESS);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_INVALID_INPUT);
        ASSERT_TRUE(TestIsErrStackEmpty());

        ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_TRUE(useMtc && !useLandmark);

        g_probeFailTargetCert = NULL;
        g_probeFailTargetKey = NULL;
        FRAME_FreeLink(client);
        FRAME_FreeLink(server);
        client = NULL;
        server = NULL;
    }

EXIT:
#ifdef HITLS_TLS_FEATURE_PROVIDER
    STUB_RESTORE(HITLS_X509_Adapt_CertCtrl);
    STUB_RESTORE(HITLS_X509_Adapt_KeyCtrl);
    STUB_RESTORE(HITLS_X509_Adapt_StoreCtrl);
#else
    if (server != NULL && server->ssl != NULL && server->ssl->config.tlsConfig.certMgrCtx != NULL) {
        if (g_probeRealCertCtrl != NULL) {
            server->ssl->config.tlsConfig.certMgrCtx->method.certCtrl = g_probeRealCertCtrl;
            g_probeRealCertCtrl = NULL;
        }
        if (g_probeRealKeyCtrl != NULL) {
            server->ssl->config.tlsConfig.certMgrCtx->method.keyCtrl = g_probeRealKeyCtrl;
            g_probeRealKeyCtrl = NULL;
        }
    }
    if (c12Cfg != NULL && c12Cfg->certMgrCtx != NULL) {
        if (origCertCtrl != NULL) {
            c12Cfg->certMgrCtx->method.certCtrl = origCertCtrl;
        }
        if (origCfgStoreCtrl != NULL) {
            c12Cfg->certMgrCtx->method.certStoreCtrl = origCfgStoreCtrl;
        }
#ifndef HITLS_TLS_FEATURE_SECURITY
        if (origCheckPrivKey != NULL) {
            c12Cfg->certMgrCtx->method.checkPrivateKey = origCheckPrivKey;
        }
#endif
    }
    if (c12Ctx != NULL && c12Ctx->config.tlsConfig.certMgrCtx != NULL && origCtxStoreCtrl != NULL) {
        c12Ctx->config.tlsConfig.certMgrCtx->method.certStoreCtrl = origCtxStoreCtrl;
    }
#endif
    if (c12Cfg != NULL && savedNullMgr != NULL) {
        c12Cfg->certMgrCtx = savedNullMgr;
    }
    g_mockOpaqueCertPtr = NULL;
    g_mockCertCtrlMode = 0;
    if (parsedPair != NULL && rxCtx != NULL) {
        SAL_CERT_PairFree(rxCtx->config.tlsConfig.certMgrCtx, parsedPair);
    }
    BSL_SAL_FREE(leafDer.data);
    BSL_SAL_FREE(extraDer);
    HITLS_MTC_TrustStoreFree(mtcStore);
    HITLS_X509_CertFree(mtcLeaf);
    CRYPT_EAL_PkeyFreeCtx(mtcLeafKey);
    HITLS_X509_StoreCtxFree(chainStore);
    SAL_CERT_X509Free(rsaInter);
    SAL_CERT_X509Free(ecdsaInter);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_Free(c12Ctx);
    HITLS_Free(rxCtx);
    HITLS_CFG_FreeConfig(c12Cfg);
    HITLS_CFG_FreeConfig(rxCfg);
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(sCfg);
#endif
}
/* END_CASE */

/** @
* @test     SDV_TLS13_MTC_WIRE_PARSE_AND_DEFERRED_MATCH_TC001
* @title    Verify T3.5 wire parsing deduplication, TAI draft-08 Appendix B/B.1 deferred matching & pattern checks,
*           T3.1 standalone/landmark properties rules, and C10/C23 TLS-layer validation consistency.
* @precon   nan
* @brief    1. Exercise shared wire parsing via ParseClientExtension (allowEmpty=true) and ParseEncryptedExtensions
*              (allowEmpty=false) for empty list, 1B/32B valid entries, 1..32B non-canonical wire entries,
*              0B/33B/truncated/listLen-mismatch invalid inputs (ALERT_DECODE_ERROR), and duplicates
*              (ALERT_ILLEGAL_PARAMETER).
*           2. Inject TAI draft-08 Appendix B invalid relative-OID IDs (plus extra non-canonical arcs) over a real
*              TLS 1.3 handshake: verify invalid-only lists fall back to X.509 without CertificateEntry match marker,
*              while valid sibling IDs in the same list still negotiate MTC and emit the empty trust_anchors marker.
*           3. Verify T3.1 standalone issuer-derived CA ID hit/miss and landmark missing-properties rejection
*              (HITLS_MTC_ERR_PROPS_ABSENT across Set, PEM-without-props, and DER) preserving old landmark slot.
*           4. Verify C10/C23 consistency across PEM buffer, config Set, and conn Set on identical valid (incl. 255B
*              pattern) and invalid property vectors (incl. TAI draft-08 Appendix B.1 4 invalid patterns).
* @expect   All wire parse, deferred matching, T3.1 property rules, and consistency checks pass.
@ */
/* BEGIN_CASE */
void SDV_TLS13_MTC_WIRE_PARSE_AND_DEFERRED_MATCH_TC001(void)
{
#ifndef HITLS_TLS_MTC
    SKIP_TEST();
#else
    HITLS_Config *sCfg = NULL;
    HITLS_Config *cCfg = NULL;
    HITLS_Config *sCfg2 = NULL;
    HITLS_Config *parseCfg = NULL;
    HITLS_Ctx *parseCtx = NULL;
    HITLS_Ctx *apiCtx = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_X509_Cert *saCert = NULL;
    HITLS_X509_Cert *lmCert = NULL;
    CRYPT_EAL_PkeyCtx *mtcKey = NULL;
    uint8_t *lmPemRaw = NULL;
    uint32_t lmPemRawLen = 0u;
    char *lmPemStr = NULL;
    uint8_t *keyRaw = NULL;
    uint32_t keyRawLen = 0u;
    uint8_t *certOnlyPem = NULL;
    uint32_t certOnlyPemLen = 0u;
    uint8_t *mutPem = NULL;
    uint32_t mutPemLen = 0u;
    BSL_Buffer lmDer = {0};

    FRAME_Init();

    /* 1. Shared wire parser checks: ParseClientExtension (allowEmpty=true) vs ParseEncryptedExtensions (false) */
    parseCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(parseCfg != NULL);
    parseCtx = HITLS_New(parseCfg);
    ASSERT_TRUE(parseCtx != NULL);
    parseCtx->method.sendAlert = MtcCaptureAlertCb;
    HS_Ctx dummyHs = {0};
    dummyHs.extFlag.haveTrustAnchors = true;
    parseCtx->hsCtx = &dummyHs;

    /* 1a. Empty list {0x00, 0x00}: ClientHello accepts; EncryptedExtensions rejects with ALERT_DECODE_ERROR */
    static const uint8_t emptyExtBody[] = {0x00u, 0x00u};
    uint8_t chBuf[128];
    uint8_t eeBuf[130];
    uint32_t chLen = MtcAppendTaExt(chBuf, 0u, sizeof(chBuf), emptyExtBody, sizeof(emptyExtBody));
    ASSERT_TRUE(chLen > 0u);
    ClientHelloMsg chMsg = {0};
    g_mtcAlertCap = (MtcAlertCapture){0};
    ASSERT_EQ(ParseClientExtension(parseCtx, chBuf, chLen, &chMsg), HITLS_SUCCESS);
    ASSERT_EQ(chMsg.extension.flag.haveTrustAnchors, true);
    ASSERT_TRUE(chMsg.extension.content.trustAnchorIds == NULL && chMsg.extension.content.trustAnchorIdsLen == 0u);
    ASSERT_EQ(g_mtcAlertCap.count, 0u);
    CleanClientHelloExtension(&chMsg);

    BSL_Uint16ToByte((uint16_t)chLen, eeBuf);
    (void)memcpy(eeBuf + 2u, chBuf, chLen);
    HS_Msg hsMsg = {0};
    g_mtcAlertCap = (MtcAlertCapture){0};
    ASSERT_EQ(ParseEncryptedExtensions(parseCtx, eeBuf, chLen + 2u, &hsMsg), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_mtcAlertCap.count, 1u);
    ASSERT_EQ(g_mtcAlertCap.level, ALERT_LEVEL_FATAL);
    ASSERT_EQ(g_mtcAlertCap.desc, ALERT_DECODE_ERROR);
    CleanEncryptedExtensions(&hsMsg.body.encryptedExtensions);

    /* 1b. Valid 1B, 32B, and 1..32B non-canonical OID wire entries accepted by BOTH ClientHello and EE */
    uint8_t body32[2u + 1u + 32u];
    BSL_Uint16ToByte(33u, body32);
    body32[2] = 32u;
    (void)memset(body32 + 3u, 0x01u, 32u);
    static const uint8_t body1[] = {0x00u, 0x02u, 0x01u, 0x01u};
    static const uint8_t bodyNonCanon[] = {0x00u, 0x06u, 0x02u, 0x80u, 0x01u, 0x02u, 0x01u, 0x81u};
    const struct {
        const uint8_t *body;
        uint32_t bodyLen;
    } validWireCases[] = {
        {body1, sizeof(body1)},
        {body32, sizeof(body32)},
        {bodyNonCanon, sizeof(bodyNonCanon)},
    };
    for (uint32_t i = 0; i < sizeof(validWireCases) / sizeof(validWireCases[0]); i++) {
        chLen = MtcAppendTaExt(chBuf, 0u, sizeof(chBuf), validWireCases[i].body, validWireCases[i].bodyLen);
        ASSERT_TRUE(chLen > 0u);
        (void)memset(&chMsg, 0, sizeof(chMsg));
        g_mtcAlertCap = (MtcAlertCapture){0};
        ASSERT_EQ(ParseClientExtension(parseCtx, chBuf, chLen, &chMsg), HITLS_SUCCESS);
        ASSERT_EQ(chMsg.extension.flag.haveTrustAnchors, true);
        ASSERT_EQ(chMsg.extension.content.trustAnchorIdsLen, validWireCases[i].bodyLen - 2u);
        ASSERT_EQ(memcmp(chMsg.extension.content.trustAnchorIds,
            validWireCases[i].body + 2u, validWireCases[i].bodyLen - 2u), 0);
        ASSERT_EQ(g_mtcAlertCap.count, 0u);
        CleanClientHelloExtension(&chMsg);

        BSL_Uint16ToByte((uint16_t)chLen, eeBuf);
        (void)memcpy(eeBuf + 2u, chBuf, chLen);
        (void)memset(&hsMsg, 0, sizeof(hsMsg));
        g_mtcAlertCap = (MtcAlertCapture){0};
        ASSERT_EQ(ParseEncryptedExtensions(parseCtx, eeBuf, chLen + 2u, &hsMsg), HITLS_SUCCESS);
        ASSERT_EQ(hsMsg.body.encryptedExtensions.haveTrustAnchors, true);
        ASSERT_EQ(hsMsg.body.encryptedExtensions.trustAnchorIdsLen, validWireCases[i].bodyLen - 2u);
        ASSERT_EQ(memcmp(hsMsg.body.encryptedExtensions.trustAnchorIds,
            validWireCases[i].body + 2u, validWireCases[i].bodyLen - 2u), 0);
        ASSERT_EQ(g_mtcAlertCap.count, 0u);
        CleanEncryptedExtensions(&hsMsg.body.encryptedExtensions);
    }

    /* 1c. Invalid wire cases rejected by BOTH ClientHello and EE with ALERT_DECODE_ERROR */
    static const uint8_t badTruncHdr1[] = {0x00u};
    static const uint8_t badListLenShort[] = {0x00u, 0x01u, 0x01u, 0x01u};
    static const uint8_t badListLenLong[] = {0x00u, 0x05u, 0x01u, 0x01u};
    static const uint8_t badZeroEntry[] = {0x00u, 0x01u, 0x00u};
    static const uint8_t badTruncEntry[] = {0x00u, 0x03u, 0x05u, 0x01u, 0x02u};
    uint8_t badOver33[2u + 1u + 33u];
    BSL_Uint16ToByte(34u, badOver33);
    badOver33[2] = 33u;
    (void)memset(badOver33 + 3u, 0x01u, 33u);
    const struct {
        const uint8_t *body;
        uint32_t bodyLen;
    } invalidWireCases[] = {
        {NULL, 0u},
        {badTruncHdr1, sizeof(badTruncHdr1)},
        {badListLenShort, sizeof(badListLenShort)},
        {badListLenLong, sizeof(badListLenLong)},
        {badZeroEntry, sizeof(badZeroEntry)},
        {badTruncEntry, sizeof(badTruncEntry)},
        {badOver33, sizeof(badOver33)},
    };
    for (uint32_t i = 0; i < sizeof(invalidWireCases) / sizeof(invalidWireCases[0]); i++) {
        chLen = MtcAppendTaExt(chBuf, 0u, sizeof(chBuf), invalidWireCases[i].body, invalidWireCases[i].bodyLen);
        ASSERT_TRUE(chLen > 0u);
        (void)memset(&chMsg, 0, sizeof(chMsg));
        g_mtcAlertCap = (MtcAlertCapture){0};
        ASSERT_EQ(ParseClientExtension(parseCtx, chBuf, chLen, &chMsg), HITLS_PARSE_INVALID_MSG_LEN);
        ASSERT_EQ(g_mtcAlertCap.count, 1u);
        ASSERT_EQ(g_mtcAlertCap.level, ALERT_LEVEL_FATAL);
        ASSERT_EQ(g_mtcAlertCap.desc, ALERT_DECODE_ERROR);
        CleanClientHelloExtension(&chMsg);

        BSL_Uint16ToByte((uint16_t)chLen, eeBuf);
        (void)memcpy(eeBuf + 2u, chBuf, chLen);
        (void)memset(&hsMsg, 0, sizeof(hsMsg));
        g_mtcAlertCap = (MtcAlertCapture){0};
        ASSERT_EQ(ParseEncryptedExtensions(parseCtx, eeBuf, chLen + 2u, &hsMsg), HITLS_PARSE_INVALID_MSG_LEN);
        ASSERT_EQ(g_mtcAlertCap.count, 1u);
        ASSERT_EQ(g_mtcAlertCap.level, ALERT_LEVEL_FATAL);
        ASSERT_EQ(g_mtcAlertCap.desc, ALERT_DECODE_ERROR);
        CleanEncryptedExtensions(&hsMsg.body.encryptedExtensions);
    }

    /* 1d. Duplicate trust_anchors extension rejected by BOTH ClientHello and EE with ALERT_ILLEGAL_PARAMETER */
    chLen = MtcAppendTaExt(chBuf, 0u, sizeof(chBuf), body1, sizeof(body1));
    chLen = MtcAppendTaExt(chBuf, chLen, sizeof(chBuf), body1, sizeof(body1));
    ASSERT_TRUE(chLen > 0u);
    (void)memset(&chMsg, 0, sizeof(chMsg));
    g_mtcAlertCap = (MtcAlertCapture){0};
    ASSERT_EQ(ParseClientExtension(parseCtx, chBuf, chLen, &chMsg), HITLS_PARSE_DUPLICATE_EXTENDED_MSG);
    ASSERT_EQ(g_mtcAlertCap.count, 1u);
    ASSERT_EQ(g_mtcAlertCap.level, ALERT_LEVEL_FATAL);
    ASSERT_EQ(g_mtcAlertCap.desc, ALERT_ILLEGAL_PARAMETER);
    CleanClientHelloExtension(&chMsg);

    BSL_Uint16ToByte((uint16_t)chLen, eeBuf);
    (void)memcpy(eeBuf + 2u, chBuf, chLen);
    (void)memset(&hsMsg, 0, sizeof(hsMsg));
    g_mtcAlertCap = (MtcAlertCapture){0};
    ASSERT_EQ(ParseEncryptedExtensions(parseCtx, eeBuf, chLen + 2u, &hsMsg), HITLS_PARSE_DUPLICATE_EXTENDED_MSG);
    ASSERT_EQ(g_mtcAlertCap.count, 1u);
    ASSERT_EQ(g_mtcAlertCap.level, ALERT_LEVEL_FATAL);
    ASSERT_EQ(g_mtcAlertCap.desc, ALERT_ILLEGAL_PARAMETER);
    CleanEncryptedExtensions(&hsMsg.body.encryptedExtensions);

    parseCtx->hsCtx = NULL;
    HITLS_Free(parseCtx);
    parseCtx = NULL;
    HITLS_CFG_FreeConfig(parseCfg);
    parseCfg = NULL;

    /* 2. Deferred matching over real TLS 1.3 handshake with TAI draft-08 Appendix B invalid IDs */
    sCfg = HITLS_CFG_NewTLS13Config();
    cCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL && cCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadCertFile(sCfg, MTC_TEST_CERT_DIR "x509.crt", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadKeyFile(sCfg, MTC_TEST_CERT_DIR "x509.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyFile(sCfg, HITLS_MTC_CERT_MODE_STANDALONE,
        MTC_TEST_CERT_DIR "standalone_mtc.pem", TLS_PARSE_FORMAT_PEM,
        MTC_TEST_CERT_DIR "mtc_server.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyFile(sCfg, HITLS_MTC_CERT_MODE_LANDMARK,
        MTC_TEST_CERT_DIR "landmark_mtc.pem", TLS_PARSE_FORMAT_PEM,
        MTC_TEST_CERT_DIR "mtc_server.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, true), HITLS_SUCCESS);

    /* TAI draft-08 Appendix B invalid IDs (8081fd597b8615 non-minimal, 81fd597b8695 truncated)
     * plus additional non-canonical relative-OIDs and landmark-prefix non-canonical arc (0x80, 0x2a). */
    static const uint8_t appBInvalidOnly[] = {
        0x07u, 0x80u, 0x81u, 0xfdu, 0x59u, 0x7bu, 0x86u, 0x15u,
        0x06u, 0x81u, 0xfdu, 0x59u, 0x7bu, 0x86u, 0x95u,
        0x01u, 0x80u,
        0x02u, 0x80u, 0x01u,
        0x01u, 0x81u,
        0x03u, 0x01u, 0x80u, 0x02u,
        0x02u, 0x01u, 0x81u,
        0x0au, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x02u, 0x01u, 0x80u, 0x2au
    };
    static const uint8_t appBWithValidLm[] = {
        0x07u, 0x80u, 0x81u, 0xfdu, 0x59u, 0x7bu, 0x86u, 0x15u,
        0x06u, 0x81u, 0xfdu, 0x59u, 0x7bu, 0x86u, 0x95u,
        0x0au, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x02u, 0x01u, 0x80u, 0x2au,
        0x09u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x02u, 0x01u, 0x2au,
        0x02u, 0x01u, 0x81u
    };
    static const uint8_t appBWithValidSa[] = {
        0x07u, 0x80u, 0x81u, 0xfdu, 0x59u, 0x7bu, 0x86u, 0x15u,
        0x06u, 0x81u, 0xfdu, 0x59u, 0x7bu, 0x86u, 0x95u,
        0x06u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u,
        0x03u, 0x01u, 0x80u, 0x02u
    };
    const struct {
        const uint8_t *rawList;
        uint32_t rawLen;
        bool expectMtc;
        bool expectLm;
        bool expectMarker;
    } deferCases[] = {
        {appBInvalidOnly, sizeof(appBInvalidOnly), false, false, false},
        {appBWithValidLm, sizeof(appBWithValidLm), true, true, true},
        {appBWithValidSa, sizeof(appBWithValidSa), true, false, true},
    };
    bool useMtc = false;
    bool useLandmark = false;
    for (uint32_t i = 0; i < sizeof(deferCases) / sizeof(deferCases[0]); i++) {
        client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
        server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
        ASSERT_TRUE(client != NULL && server != NULL);
#ifdef HITLS_TLS_FEATURE_INDICATOR
        MtcCertExtObserver obs = {0};
        ASSERT_EQ(HITLS_SetMsgCb(client->ssl, MtcCertExtMsgCb), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_SetMsgCbArg(client->ssl, &obs), HITLS_SUCCESS);
#endif

        /* Bypass local config canonicality gate to send raw peer wire trust_anchors list */
        BSL_SAL_FREE(client->ssl->config.tlsConfig.requestedTrustAnchorIds);
        client->ssl->config.tlsConfig.requestedTrustAnchorIds =
            (uint8_t *)BSL_SAL_Dump(deferCases[i].rawList, deferCases[i].rawLen);
        ASSERT_TRUE(client->ssl->config.tlsConfig.requestedTrustAnchorIds != NULL);
        client->ssl->config.tlsConfig.requestedTrustAnchorIdsLen = deferCases[i].rawLen;
        client->ssl->config.tlsConfig.hasRequestedTrustAnchors = true;

        ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, deferCases[i].expectMtc);
        ASSERT_EQ(useLandmark, deferCases[i].expectLm);
#ifdef HITLS_TLS_FEATURE_INDICATOR
        ASSERT_EQ(obs.sawCertMsg, true);
        ASSERT_EQ(obs.sawTrustAnchorsMatchMarker, deferCases[i].expectMarker);
#endif
        FRAME_FreeLink(client);
        FRAME_FreeLink(server);
        client = NULL;
        server = NULL;
    }

    /* 3. T3.1 standalone issuer-derived CA ID hit/miss & landmark missing properties preserving old slot */
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, MTC_TEST_CERT_DIR "standalone_mtc.pem", &saCert),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, MTC_TEST_CERT_DIR "landmark_mtc.pem", &lmCert),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_PEM, CRYPT_PRIKEY_ECC,
        MTC_TEST_CERT_DIR "mtc_server.key", NULL, 0, &mtcKey), CRYPT_SUCCESS);
    ASSERT_EQ(BSL_SAL_ReadFile(MTC_TEST_CERT_DIR "landmark_mtc.pem", &lmPemRaw, &lmPemRawLen), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ReadFile(MTC_TEST_CERT_DIR "mtc_server.key", &keyRaw, &keyRawLen), BSL_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, lmCert, &lmDer), HITLS_PKI_SUCCESS);

    /* Extract CERTIFICATE-only PEM block (no CERTIFICATE PROPERTIES) */
    lmPemStr = (char *)BSL_SAL_Malloc(lmPemRawLen + 1u);
    ASSERT_TRUE(lmPemStr != NULL);
    (void)memcpy(lmPemStr, lmPemRaw, lmPemRawLen);
    lmPemStr[lmPemRawLen] = '\0';
    const char *certBeg = strstr(lmPemStr, "-----BEGIN CERTIFICATE-----");
    const char *certEnd = strstr(lmPemStr, "-----END CERTIFICATE-----");
    ASSERT_TRUE(certBeg != NULL && certEnd != NULL && certEnd > certBeg);
    certOnlyPemLen = (uint32_t)(certEnd - certBeg) + (uint32_t)strlen("-----END CERTIFICATE-----");
    certOnlyPem = (uint8_t *)BSL_SAL_Malloc(certOnlyPemLen + 2u);
    ASSERT_TRUE(certOnlyPem != NULL);
    (void)memcpy(certOnlyPem, certBeg, certOnlyPemLen);
    certOnlyPem[certOnlyPemLen++] = '\n';
    certOnlyPem[certOnlyPemLen] = '\0';
    BSL_SAL_FREE(lmPemStr);

    sCfg2 = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg2 != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg2, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg2, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadCertFile(sCfg2, MTC_TEST_CERT_DIR "x509.crt", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadKeyFile(sCfg2, MTC_TEST_CERT_DIR "x509.key", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    /* Standalone loaded with NULL/0 properties -> issuer-derived CA ID fallback */
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg2, HITLS_MTC_CERT_MODE_STANDALONE,
        saCert, mtcKey, NULL, 0, true), HITLS_SUCCESS);
    /* Landmark loaded with valid PEM properties */
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyBuffer(sCfg2, HITLS_MTC_CERT_MODE_LANDMARK,
        lmPemRaw, lmPemRawLen, TLS_PARSE_FORMAT_PEM, keyRaw, keyRawLen, TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);

    static const uint8_t saReqHit[] = {0x06u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u};
    static const uint8_t saReqMiss[] = {0x06u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x09u};
    static const uint8_t lmReqHit[] = {0x09u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x02u, 0x01u, 0x2au};

    /* 3a. Standalone issuer-derived CA ID HIT */
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    server = FRAME_CreateLinkBase(sCfg2, BSL_UIO_TCP, false);
    ASSERT_TRUE(client != NULL && server != NULL);
#ifdef HITLS_TLS_FEATURE_INDICATOR
    MtcCertExtObserver hitObs = {0};
    ASSERT_EQ(HITLS_SetMsgCb(client->ssl, MtcCertExtMsgCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMsgCbArg(client->ssl, &hitObs), HITLS_SUCCESS);
#endif
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, saReqHit, sizeof(saReqHit)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, false);
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_EQ(hitObs.sawTrustAnchorsMatchMarker, true);
#endif
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    /* 3b. Standalone issuer-derived CA ID MISS -> X.509 fallback, no match marker */
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    server = FRAME_CreateLinkBase(sCfg2, BSL_UIO_TCP, false);
    ASSERT_TRUE(client != NULL && server != NULL);
#ifdef HITLS_TLS_FEATURE_INDICATOR
    MtcCertExtObserver missObs = {0};
    ASSERT_EQ(HITLS_SetMsgCb(client->ssl, MtcCertExtMsgCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMsgCbArg(client->ssl, &missObs), HITLS_SUCCESS);
#endif
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, saReqMiss, sizeof(saReqMiss)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, false);
    ASSERT_EQ(useLandmark, false);
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_EQ(missObs.sawTrustAnchorsMatchMarker, false);
#endif
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    /* 3c. Landmark without properties rejected with HITLS_MTC_ERR_PROPS_ABSENT across Set, PEM-only, and DER */
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg2, HITLS_MTC_CERT_MODE_LANDMARK,
        lmCert, mtcKey, NULL, 0, true), HITLS_MTC_ERR_PROPS_ABSENT);
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyBuffer(sCfg2, HITLS_MTC_CERT_MODE_LANDMARK,
        certOnlyPem, certOnlyPemLen, TLS_PARSE_FORMAT_PEM,
        keyRaw, keyRawLen, TLS_PARSE_FORMAT_PEM), HITLS_MTC_ERR_PROPS_ABSENT);
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyBuffer(sCfg2, HITLS_MTC_CERT_MODE_LANDMARK,
        lmDer.data, lmDer.dataLen, TLS_PARSE_FORMAT_ASN1,
        keyRaw, keyRawLen, TLS_PARSE_FORMAT_PEM), HITLS_MTC_ERR_PROPS_ABSENT);

    /* Existing landmark slot MUST remain intact after failed replacements */
    client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
    server = FRAME_CreateLinkBase(sCfg2, BSL_UIO_TCP, false);
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(HITLS_SetRequestedTrustAnchorIds(client->ssl, lmReqHit, sizeof(lmReqHit)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
    ASSERT_EQ(useMtc, true);
    ASSERT_EQ(useLandmark, true);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    client = NULL;
    server = NULL;

    /* 4. C10/C23 TLS-layer consistency: PEM LoadBuffer, Config Set, and Conn Set agree on valid (incl. 255B pattern)
     *    and invalid vectors (incl. TAI draft-08 Appendix B.1 4 invalid patterns). Real CLI consistency with
     *    ConfigureMtcServer is additionally verified in UT_HITLS_APP_MtcThreeEntryConsistency_TC001. */
    apiCtx = HITLS_New(sCfg2);
    ASSERT_TRUE(apiCtx != NULL);

    static const uint8_t caId[] = {0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u};
    static const uint8_t wrongCaLmAnchor[] = {0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x04u, 0x01u, 0x01u, 0x2au};
    static const uint8_t wrongLogLmAnchor[] = {0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x01u, 0x02u, 0x2au};
    static const uint8_t rightLmAnchor[] = {0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x01u, 0x01u, 0x2au};
    static const uint8_t badRangePat[] = {0x05u, 0x02u};
    /* Exact TAI draft-08 Appendix B.1 four invalid patterns */
    static const uint8_t appB1PatOdd[] = {0x81u, 0xfdu, 0x59u};
    static const uint8_t appB1PatTruncMin[] = {0x81u, 0xfdu};
    static const uint8_t appB1PatTruncMax[] = {0x81u, 0xfdu, 0x59u, 0x81u, 0xffu, 0xffu};
    static const uint8_t appB1PatInfMin[] = {0x80u, 0x42u};
    static const uint8_t nonCanonAnchor[] = {0x80u, 0x01u};
    uint8_t over33Anchor[33];
    (void)memset(over33Anchor, 0x01u, sizeof(over33Anchor));

    /* Exact 255-byte valid landmark pattern matching caId + logNumber=1 + [42, bigMax] */
    static const uint8_t pat255Prefix[16] = {
        0x82u, 0xdbu, 0x4eu, 0x82u, 0xdbu, 0x4eu,
        0x03u, 0x03u, 0x01u, 0x01u, 0x03u, 0x03u,
        0x02u, 0x02u, 0x01u, 0x01u
    };
    uint8_t validPat255[255];
    (void)memcpy(validPat255, pat255Prefix, sizeof(pat255Prefix));
    validPat255[16] = 0x2au;
    (void)memset(validPat255 + 17u, 0x81u, 237u);
    validPat255[254] = 0x01u;
    uint8_t validPat255Blob[320];
    uint32_t validPat255BlobLen = TlsMtcBuildPropsBlob(rightLmAnchor, sizeof(rightLmAnchor),
        validPat255, sizeof(validPat255), validPat255Blob, sizeof(validPat255Blob));
    ASSERT_TRUE(validPat255BlobLen > 0u);

    /* Raw properties wire blobs for structural edge cases */
    /* Empty pattern (type=0 valid anchor + type=1 with listLen=1, patternLen=0) -> HITLS_MTC_ERR_PROPS_RANGE */
    uint8_t emptyPatBlob[64];
    uint32_t emptyPatBlobLen = 0u;
    {
        uint32_t bodyLen = (4u + (uint32_t)sizeof(rightLmAnchor)) + (4u + 3u);
        BSL_Uint16ToByte((uint16_t)bodyLen, emptyPatBlob);
        uint32_t off = 2u;
        BSL_Uint16ToByte(0u, &emptyPatBlob[off]);
        BSL_Uint16ToByte((uint16_t)sizeof(rightLmAnchor), &emptyPatBlob[off + 2u]);
        (void)memcpy(&emptyPatBlob[off + 4u], rightLmAnchor, sizeof(rightLmAnchor));
        off += 4u + (uint32_t)sizeof(rightLmAnchor);
        BSL_Uint16ToByte(1u, &emptyPatBlob[off]);
        BSL_Uint16ToByte(3u, &emptyPatBlob[off + 2u]);
        BSL_Uint16ToByte(1u, &emptyPatBlob[off + 4u]);
        emptyPatBlob[off + 6u] = 0u;
        emptyPatBlobLen = off + 7u;
    }
    /* Duplicate type=0 -> HITLS_MTC_ERR_PROPS_TYPE */
    uint8_t dupTypeBlob[64];
    uint32_t dupTypeBlobLen = 0u;
    {
        uint32_t entryLen = 4u + (uint32_t)sizeof(rightLmAnchor);
        BSL_Uint16ToByte((uint16_t)(2u * entryLen), dupTypeBlob);
        uint32_t off = 2u;
        for (int k = 0; k < 2; k++) {
            BSL_Uint16ToByte(0u, &dupTypeBlob[off]);
            BSL_Uint16ToByte((uint16_t)sizeof(rightLmAnchor), &dupTypeBlob[off + 2u]);
            (void)memcpy(&dupTypeBlob[off + 4u], rightLmAnchor, sizeof(rightLmAnchor));
            off += entryLen;
        }
        dupTypeBlobLen = off;
    }
    /* Out-of-order type=1 before type=0 -> HITLS_MTC_ERR_PROPS_TYPE */
    uint8_t oooTypeBlob[64];
    uint32_t oooTypeBlobLen = 0u;
    {
        static const uint8_t okPat[] = {0x01u, 0x01u};
        uint32_t p1Len = 4u + 2u + 1u + (uint32_t)sizeof(okPat);
        uint32_t p0Len = 4u + (uint32_t)sizeof(rightLmAnchor);
        BSL_Uint16ToByte((uint16_t)(p1Len + p0Len), oooTypeBlob);
        uint32_t off = 2u;
        BSL_Uint16ToByte(1u, &oooTypeBlob[off]);
        BSL_Uint16ToByte((uint16_t)(2u + 1u + sizeof(okPat)), &oooTypeBlob[off + 2u]);
        BSL_Uint16ToByte((uint16_t)(1u + sizeof(okPat)), &oooTypeBlob[off + 4u]);
        oooTypeBlob[off + 6u] = (uint8_t)sizeof(okPat);
        (void)memcpy(&oooTypeBlob[off + 7u], okPat, sizeof(okPat));
        off += p1Len;
        BSL_Uint16ToByte(0u, &oooTypeBlob[off]);
        BSL_Uint16ToByte((uint16_t)sizeof(rightLmAnchor), &oooTypeBlob[off + 2u]);
        (void)memcpy(&oooTypeBlob[off + 4u], rightLmAnchor, sizeof(rightLmAnchor));
        oooTypeBlobLen = off + p0Len;
    }

    uint8_t badRangeBlob[64];
    uint32_t badRangeBlobLen = TlsMtcBuildPropsBlob(rightLmAnchor, sizeof(rightLmAnchor),
        badRangePat, sizeof(badRangePat), badRangeBlob, sizeof(badRangeBlob));
    uint8_t appB1OddBlob[64];
    uint32_t appB1OddBlobLen = TlsMtcBuildPropsBlob(rightLmAnchor, sizeof(rightLmAnchor),
        appB1PatOdd, sizeof(appB1PatOdd), appB1OddBlob, sizeof(appB1OddBlob));
    uint8_t appB1TruncMinBlob[64];
    uint32_t appB1TruncMinBlobLen = TlsMtcBuildPropsBlob(rightLmAnchor, sizeof(rightLmAnchor),
        appB1PatTruncMin, sizeof(appB1PatTruncMin), appB1TruncMinBlob, sizeof(appB1TruncMinBlob));
    uint8_t appB1TruncMaxBlob[64];
    uint32_t appB1TruncMaxBlobLen = TlsMtcBuildPropsBlob(rightLmAnchor, sizeof(rightLmAnchor),
        appB1PatTruncMax, sizeof(appB1PatTruncMax), appB1TruncMaxBlob, sizeof(appB1TruncMaxBlob));
    uint8_t appB1InfMinBlob[64];
    uint32_t appB1InfMinBlobLen = TlsMtcBuildPropsBlob(rightLmAnchor, sizeof(rightLmAnchor),
        appB1PatInfMin, sizeof(appB1PatInfMin), appB1InfMinBlob, sizeof(appB1InfMinBlob));
    uint8_t wrongModeBlob[64];
    uint32_t wrongModeBlobLen = TlsMtcBuildPropsBlob(caId, sizeof(caId), NULL, 0,
        wrongModeBlob, sizeof(wrongModeBlob));
    uint8_t wrongCaBlob[64];
    uint32_t wrongCaBlobLen = TlsMtcBuildPropsBlob(wrongCaLmAnchor, sizeof(wrongCaLmAnchor), NULL, 0,
        wrongCaBlob, sizeof(wrongCaBlob));
    uint8_t wrongLogBlob[64];
    uint32_t wrongLogBlobLen = TlsMtcBuildPropsBlob(wrongLogLmAnchor, sizeof(wrongLogLmAnchor), NULL, 0,
        wrongLogBlob, sizeof(wrongLogBlob));
    uint8_t nonCanonBlob[64];
    uint32_t nonCanonBlobLen = TlsMtcBuildPropsBlob(nonCanonAnchor, sizeof(nonCanonAnchor), NULL, 0,
        nonCanonBlob, sizeof(nonCanonBlob));
    uint8_t over33Blob[64];
    uint32_t over33BlobLen = TlsMtcBuildPropsBlob(over33Anchor, sizeof(over33Anchor), NULL, 0,
        over33Blob, sizeof(over33Blob));
    ASSERT_TRUE(badRangeBlobLen > 0u && appB1OddBlobLen > 0u && appB1TruncMinBlobLen > 0u &&
        appB1TruncMaxBlobLen > 0u && appB1InfMinBlobLen > 0u && wrongModeBlobLen > 0u &&
        wrongCaBlobLen > 0u && wrongLogBlobLen > 0u && nonCanonBlobLen > 0u && over33BlobLen > 0u);

    const struct {
        const uint8_t *blob;
        uint32_t blobLen;
        int32_t expectRet;
    } consistencyCases[] = {
        {validPat255Blob, validPat255BlobLen, HITLS_SUCCESS},
        {emptyPatBlob, emptyPatBlobLen, HITLS_MTC_ERR_PROPS_RANGE},
        {badRangeBlob, badRangeBlobLen, HITLS_MTC_ERR_PROPS_RANGE},
        {appB1OddBlob, appB1OddBlobLen, HITLS_MTC_ERR_PROPS_RANGE},
        {appB1TruncMinBlob, appB1TruncMinBlobLen, HITLS_MTC_ERR_PROPS_RANGE},
        {appB1TruncMaxBlob, appB1TruncMaxBlobLen, HITLS_MTC_ERR_PROPS_RANGE},
        {appB1InfMinBlob, appB1InfMinBlobLen, HITLS_MTC_ERR_PROPS_RANGE},
        {wrongModeBlob, wrongModeBlobLen, HITLS_MTC_ERR_PROPS_ID_MISMATCH},
        {wrongCaBlob, wrongCaBlobLen, HITLS_MTC_ERR_PROPS_ID_MISMATCH},
        {wrongLogBlob, wrongLogBlobLen, HITLS_MTC_ERR_PROPS_ID_MISMATCH},
        {dupTypeBlob, dupTypeBlobLen, HITLS_MTC_ERR_PROPS_TYPE},
        {oooTypeBlob, oooTypeBlobLen, HITLS_MTC_ERR_PROPS_TYPE},
        {nonCanonBlob, nonCanonBlobLen, HITLS_MTC_ERR_PROPS_OID},
        {over33Blob, over33BlobLen, HITLS_MTC_ERR_PROPS_OID},
    };
    for (uint32_t i = 0; i < sizeof(consistencyCases) / sizeof(consistencyCases[0]); i++) {
        int32_t cfgSetRet = HITLS_CFG_SetMtcCertAndKey(sCfg2, HITLS_MTC_CERT_MODE_LANDMARK,
            lmCert, mtcKey, consistencyCases[i].blob, consistencyCases[i].blobLen, true);
        int32_t ctxSetRet = HITLS_SetMtcCertAndKey(apiCtx, HITLS_MTC_CERT_MODE_LANDMARK,
            lmCert, mtcKey, consistencyCases[i].blob, consistencyCases[i].blobLen, true);
        ASSERT_TRUE(MtcBuildPemWithProps(certOnlyPem, certOnlyPemLen,
            consistencyCases[i].blob, consistencyCases[i].blobLen, &mutPem, &mutPemLen));
        int32_t pemBufRet = HITLS_CFG_LoadMtcCertAndKeyBuffer(sCfg2, HITLS_MTC_CERT_MODE_LANDMARK,
            mutPem, mutPemLen, TLS_PARSE_FORMAT_PEM, keyRaw, keyRawLen, TLS_PARSE_FORMAT_PEM);
        BSL_SAL_FREE(mutPem);
        ASSERT_EQ(cfgSetRet, consistencyCases[i].expectRet);
        ASSERT_EQ(ctxSetRet, consistencyCases[i].expectRet);
        ASSERT_EQ(pemBufRet, consistencyCases[i].expectRet);
    }

EXIT:
    if (parseCtx != NULL) {
        parseCtx->hsCtx = NULL;
        HITLS_Free(parseCtx);
    }
    HITLS_CFG_FreeConfig(parseCfg);
    BSL_SAL_FREE(mutPem);
    BSL_SAL_FREE(certOnlyPem);
    BSL_SAL_FREE(lmPemStr);
    BSL_SAL_FREE(lmDer.data);
    BSL_SAL_FREE(lmPemRaw);
    BSL_SAL_FREE(keyRaw);
    HITLS_X509_CertFree(saCert);
    HITLS_X509_CertFree(lmCert);
    CRYPT_EAL_PkeyFreeCtx(mtcKey);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_Free(apiCtx);
    HITLS_CFG_FreeConfig(sCfg2);
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(sCfg);
#endif
}
/* END_CASE */

#ifdef HITLS_TLS_MTC
static bool TlsMtcAppendRelOidText(const uint8_t *oid, uint32_t oidLen, char *out, uint32_t outCap, uint32_t *outLen)
{
    static const char prefix[] = "oid/1.3.6.1.4.1.";
    uint32_t pfxLen = (uint32_t)(sizeof(prefix) - 1u);
    if (pfxLen >= outCap) {
        return false;
    }
    (void)memcpy(out, prefix, pfxLen);
    uint32_t pos = pfxLen;
    uint32_t i = 0;
    bool first = true;
    while (i < oidLen) {
        uint64_t val = 0;
        for (;;) {
            if (i >= oidLen) {
                return false;
            }
            uint8_t b = oid[i++];
            val = (val << 7) | (uint64_t)(b & 0x7Fu);
            if ((b & 0x80u) == 0u) {
                break;
            }
        }
        int n = snprintf(out + pos, outCap - pos, first ? "%llu" : ".%llu", (unsigned long long)val);
        if (n <= 0 || (uint32_t)n >= outCap - pos) {
            return false;
        }
        pos += (uint32_t)n;
        first = false;
    }
    *outLen = pos;
    return true;
}

static bool TlsMtcBuildX509CaAndLeaf(CRYPT_EAL_PkeyCtx **caKeyOut, TlsMtcDerBuf *caDerOut,
                                     HITLS_X509_Cert **leafCertOut, CRYPT_EAL_PkeyCtx **leafKeyOut)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t ecdsaSha256Alg[] = {0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};
    static const uint8_t caDnDer[] = {0x30, 0x16, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C,
                                      0x0B, 'm',  't',  'c',  '-',  't',  '5',  '2',  '-',  'c',  'a',  '1'};
    static const uint8_t leafDnDer[] = {0x30, 0x1B, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04,
                                        0x03, 0x0C, 0x10, 'm',  't',  'c',  '.',  'e',  'x',  'a',
                                        'm',  'p',  'l',  'e',  '.',  't',  'e',  's',  't'};
    static const uint8_t validityDer[] = {0x30, 0x1E, 0x17, 0x0D, '2', '0', '0',  '1',  '0', '1', '0',
                                          '0',  '0',  '0',  '0',  '0', 'Z', 0x17, 0x0D, '4', '9', '1',
                                          '2',  '3',  '1',  '2',  '3', '5', '9',  '5',  '9', 'Z'};
    static const uint8_t caExts[] = {0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04,
                                     0x05, 0x30, 0x03, 0x01, 0x01, 0xFF, 0x30, 0x0E, 0x06, 0x03, 0x55,
                                     0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x02, 0x84};
    static const uint8_t leafExts[] = {
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0E,
        0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13,
        0x06, 0x03, 0x55, 0x1D, 0x25, 0x04, 0x0C, 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05,
        0x07, 0x03, 0x01, 0x30, 0x1B, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x04, 0x14, 0x30, 0x12, 0x82, 0x10,
        'm',  't',  'c',  '.',  'e',  'x',  'a',  'm',  'p',  'l',  'e',  '.',  't',  'e',  's',  't'};
    static const uint8_t ser1[] = {0x02, 0x01, 0x01};
    static const uint8_t ser2[] = {0x02, 0x01, 0x02};

    CRYPT_EAL_PkeyCtx *caKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDSA);
    CRYPT_EAL_PkeyCtx *leafKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDSA);
    BSL_Buffer caSpki = {0}, leafSpki = {0};
    TlsMtcDerBuf caBody = {0}, caExtSeq = {0}, caExtWrap = {0}, caTbs = {0}, caBitStr = {0}, caCertBody = {0};
    TlsMtcDerBuf lfBody = {0}, lfExtSeq = {0}, lfExtWrap = {0}, lfTbs = {0}, lfBitStr = {0}, lfCertBody = {0};
    TlsMtcDerBuf lfCertDer = {0};
    uint8_t sig[128];
    uint32_t sigLen = sizeof(sig);
    uint8_t zeroUnused = 0;
    HITLS_X509_Cert *leafCert = NULL;
    bool ok = false;

    if (caKey == NULL || leafKey == NULL || CRYPT_EAL_PkeySetParaById(caKey, CRYPT_ECC_NISTP256) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeyGen(caKey) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeySetParaById(leafKey, CRYPT_ECC_NISTP256) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeyGen(leafKey) != CRYPT_SUCCESS ||
        CRYPT_EAL_EncodeBuffKey(caKey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &caSpki) != CRYPT_SUCCESS ||
        CRYPT_EAL_EncodeBuffKey(leafKey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &leafSpki) != CRYPT_SUCCESS) {
        goto CLEANUP;
    }

    if (!TlsMtcDerAppendTlv(&caExtSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, caExts, sizeof(caExts)) ||
        !TlsMtcDerAppendTlv(&caExtWrap, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u, caExtSeq.data,
                            caExtSeq.len) ||
        !TlsMtcDerAppendRaw(&caBody, v3Der, sizeof(v3Der)) || !TlsMtcDerAppendRaw(&caBody, ser1, sizeof(ser1)) ||
        !TlsMtcDerAppendRaw(&caBody, ecdsaSha256Alg, sizeof(ecdsaSha256Alg)) ||
        !TlsMtcDerAppendRaw(&caBody, caDnDer, sizeof(caDnDer)) ||
        !TlsMtcDerAppendRaw(&caBody, validityDer, sizeof(validityDer)) ||
        !TlsMtcDerAppendRaw(&caBody, caDnDer, sizeof(caDnDer)) ||
        !TlsMtcDerAppendRaw(&caBody, caSpki.data, caSpki.dataLen) ||
        !TlsMtcDerAppendRaw(&caBody, caExtWrap.data, caExtWrap.len) ||
        !TlsMtcDerAppendTlv(&caTbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, caBody.data, caBody.len) ||
        CRYPT_EAL_PkeySign(caKey, CRYPT_MD_SHA256, caTbs.data, caTbs.len, sig, &sigLen) != CRYPT_SUCCESS ||
        !TlsMtcDerAppendRaw(&caBitStr, &zeroUnused, 1u) || !TlsMtcDerAppendRaw(&caBitStr, sig, sigLen) ||
        !TlsMtcDerAppendRaw(&caCertBody, caTbs.data, caTbs.len) ||
        !TlsMtcDerAppendRaw(&caCertBody, ecdsaSha256Alg, sizeof(ecdsaSha256Alg)) ||
        !TlsMtcDerAppendTlv(&caCertBody, BSL_ASN1_TAG_BITSTRING, caBitStr.data, caBitStr.len) ||
        !TlsMtcDerAppendTlv(caDerOut, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, caCertBody.data,
                            caCertBody.len)) {
        goto CLEANUP;
    }

    sigLen = sizeof(sig);
    if (!TlsMtcDerAppendTlv(&lfExtSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, leafExts, sizeof(leafExts)) ||
        !TlsMtcDerAppendTlv(&lfExtWrap, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u, lfExtSeq.data,
                            lfExtSeq.len) ||
        !TlsMtcDerAppendRaw(&lfBody, v3Der, sizeof(v3Der)) || !TlsMtcDerAppendRaw(&lfBody, ser2, sizeof(ser2)) ||
        !TlsMtcDerAppendRaw(&lfBody, ecdsaSha256Alg, sizeof(ecdsaSha256Alg)) ||
        !TlsMtcDerAppendRaw(&lfBody, caDnDer, sizeof(caDnDer)) ||
        !TlsMtcDerAppendRaw(&lfBody, validityDer, sizeof(validityDer)) ||
        !TlsMtcDerAppendRaw(&lfBody, leafDnDer, sizeof(leafDnDer)) ||
        !TlsMtcDerAppendRaw(&lfBody, leafSpki.data, leafSpki.dataLen) ||
        !TlsMtcDerAppendRaw(&lfBody, lfExtWrap.data, lfExtWrap.len) ||
        !TlsMtcDerAppendTlv(&lfTbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, lfBody.data, lfBody.len) ||
        CRYPT_EAL_PkeySign(caKey, CRYPT_MD_SHA256, lfTbs.data, lfTbs.len, sig, &sigLen) != CRYPT_SUCCESS ||
        !TlsMtcDerAppendRaw(&lfBitStr, &zeroUnused, 1u) || !TlsMtcDerAppendRaw(&lfBitStr, sig, sigLen) ||
        !TlsMtcDerAppendRaw(&lfCertBody, lfTbs.data, lfTbs.len) ||
        !TlsMtcDerAppendRaw(&lfCertBody, ecdsaSha256Alg, sizeof(ecdsaSha256Alg)) ||
        !TlsMtcDerAppendTlv(&lfCertBody, BSL_ASN1_TAG_BITSTRING, lfBitStr.data, lfBitStr.len) ||
        !TlsMtcDerAppendTlv(&lfCertDer, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, lfCertBody.data,
                            lfCertBody.len)) {
        goto CLEANUP;
    }

    BSL_Buffer leafEnc = {lfCertDer.data, lfCertDer.len};
    if (HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &leafEnc, &leafCert) != HITLS_PKI_SUCCESS) {
        goto CLEANUP;
    }
    *caKeyOut = caKey;
    *leafCertOut = leafCert;
    *leafKeyOut = leafKey;
    caKey = NULL;
    leafCert = NULL;
    leafKey = NULL;
    ok = true;

CLEANUP:
    HITLS_X509_CertFree(leafCert);
    CRYPT_EAL_PkeyFreeCtx(caKey);
    CRYPT_EAL_PkeyFreeCtx(leafKey);
    BSL_SAL_FREE(caSpki.data);
    BSL_SAL_FREE(leafSpki.data);
    TlsMtcDerFree(&caBody);
    TlsMtcDerFree(&caExtSeq);
    TlsMtcDerFree(&caExtWrap);
    TlsMtcDerFree(&caTbs);
    TlsMtcDerFree(&caBitStr);
    TlsMtcDerFree(&caCertBody);
    TlsMtcDerFree(&lfBody);
    TlsMtcDerFree(&lfExtSeq);
    TlsMtcDerFree(&lfExtWrap);
    TlsMtcDerFree(&lfTbs);
    TlsMtcDerFree(&lfBitStr);
    TlsMtcDerFree(&lfCertBody);
    TlsMtcDerFree(&lfCertDer);
    return ok;
}

static bool TlsMtcBuildVerifiableStandaloneCert(const CRYPT_EAL_PkeyCtx *mtcCaKey, const uint8_t *caId,
                                                uint32_t caIdLen, uint64_t serialNum, HITLS_X509_Cert **certOut,
                                                CRYPT_EAL_PkeyCtx **keyOut)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t mtcAlgDer[] = {0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43};
    static const uint8_t rdnaOid[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03};
    static const uint8_t validityDer[] = {0x30, 0x1E, 0x17, 0x0D, '2', '0', '0',  '1',  '0', '1', '0',
                                          '0',  '0',  '0',  '0',  '0', 'Z', 0x17, 0x0D, '4', '9', '1',
                                          '2',  '3',  '1',  '2',  '3', '5', '9',  '5',  '9', 'Z'};
    static const uint8_t emptyNameDer[] = {0x30, 0x00};
    static const uint8_t extsBodyDer[] = {
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0E, 0x06,
        0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03,
        0x55, 0x1D, 0x25, 0x04, 0x0C, 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        0x30, 0x1E, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x01, 0x01, 0xFF, 0x04, 0x14, 0x30, 0x12, 0x82, 0x10, 'm',
        't',  'c',  '.',  'e',  'x',  'a',  'm',  'p',  'l',  'e',  '.',  't',  'e',  's',  't'};
    static const uint8_t cosignLabel[12] = {'s', 'u', 'b', 't', 'r', 'e', 'e', '/', 'v', '1', '\n', '\0'};

    uint8_t rawSer[sizeof(uint64_t)];
    BSL_Uint64ToByte(serialNum, rawSer);
    uint32_t firstNonZero = 0;
    while (firstNonZero < (uint32_t)sizeof(uint64_t) - 1u && rawSer[firstNonZero] == 0u) {
        firstNonZero++;
    }
    uint8_t serVal[sizeof(uint64_t) + 1u];
    uint32_t serValLen = 0;
    if ((rawSer[firstNonZero] & 0x80u) != 0u) {
        serVal[serValLen++] = 0x00u;
    }
    uint32_t serMagLen = (uint32_t)sizeof(uint64_t) - firstNonZero;
    (void)memcpy(serVal + serValLen, rawSer + firstNonZero, serMagLen);
    serValLen += serMagLen;

    uint64_t idx = serialNum & UINT64_C(0xFFFFFFFFFFFF);
    uint16_t logNum = (uint16_t)(serialNum >> 48);

    CRYPT_EAL_PkeyCtx *key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDSA);
    BSL_Buffer spki = {0};
    TlsMtcDerBuf serialTlv = {0}, atv = {0}, rdn = {0}, rdnSet = {0}, issuer = {0};
    TlsMtcDerBuf extSeq = {0}, extWrap = {0}, tbsBody = {0}, tbs = {0};
    TlsMtcDerBuf bitStr = {0}, certBody = {0}, certDer = {0};
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_X509_Cert *cert = NULL;
    bool ok = false;

    if (key == NULL || CRYPT_EAL_PkeySetParaById(key, CRYPT_ECC_NISTP256) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeyGen(key) != CRYPT_SUCCESS ||
        CRYPT_EAL_EncodeBuffKey(key, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &spki) != CRYPT_SUCCESS) {
        goto CLEANUP;
    }
    if (!TlsMtcDerAppendTlv(&serialTlv, BSL_ASN1_TAG_INTEGER, serVal, serValLen) ||
        !TlsMtcDerAppendTlv(&atv, BSL_ASN1_TAG_OBJECT_ID, rdnaOid, sizeof(rdnaOid)) ||
        !TlsMtcDerAppendTlv(&atv, BSL_ASN1_TAG_RALATIVE_ID, caId, caIdLen) ||
        !TlsMtcDerAppendTlv(&rdn, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, atv.data, atv.len) ||
        !TlsMtcDerAppendTlv(&rdnSet, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET, rdn.data, rdn.len) ||
        !TlsMtcDerAppendTlv(&issuer, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, rdnSet.data, rdnSet.len) ||
        !TlsMtcDerAppendTlv(&extSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, extsBodyDer,
                            sizeof(extsBodyDer)) ||
        !TlsMtcDerAppendTlv(&extWrap, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u, extSeq.data,
                            extSeq.len) ||
        !TlsMtcDerAppendRaw(&tbsBody, v3Der, sizeof(v3Der)) ||
        !TlsMtcDerAppendRaw(&tbsBody, serialTlv.data, serialTlv.len) ||
        !TlsMtcDerAppendRaw(&tbsBody, mtcAlgDer, sizeof(mtcAlgDer)) ||
        !TlsMtcDerAppendRaw(&tbsBody, issuer.data, issuer.len) ||
        !TlsMtcDerAppendRaw(&tbsBody, validityDer, sizeof(validityDer)) ||
        !TlsMtcDerAppendRaw(&tbsBody, emptyNameDer, sizeof(emptyNameDer)) ||
        !TlsMtcDerAppendRaw(&tbsBody, spki.data, spki.dataLen) ||
        !TlsMtcDerAppendRaw(&tbsBody, extWrap.data, extWrap.len) ||
        !TlsMtcDerAppendTlv(&tbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, tbsBody.data, tbsBody.len)) {
        goto CLEANUP;
    }

    const uint8_t *spkiAlgTlv = NULL;
    uint32_t spkiAlgTlvLen = 0;
    uint8_t spkiHash[32], entryHash[32];
    uint32_t spkiHashLen = sizeof(spkiHash), entryHashLen = sizeof(entryHash);
    uint8_t leafPrefix[] = {0x00, 0x00, 0x00, 0x00, 0x01};
    uint8_t octetHdr[2] = {BSL_ASN1_TAG_OCTETSTRING, 32u};
    if (!TlsMtcExtractFirstChildTlv(spki.data, spki.dataLen, &spkiAlgTlv, &spkiAlgTlvLen) ||
        CRYPT_EAL_Md(CRYPT_MD_SHA256, spki.data, spki.dataLen, spkiHash, &spkiHashLen) != CRYPT_SUCCESS) {
        goto CLEANUP;
    }
    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    if (md == NULL || CRYPT_EAL_MdInit(md) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, leafPrefix, sizeof(leafPrefix)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, v3Der, sizeof(v3Der)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, issuer.data, issuer.len) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, validityDer, sizeof(validityDer)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, emptyNameDer, sizeof(emptyNameDer)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, spkiAlgTlv, spkiAlgTlvLen) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, octetHdr, sizeof(octetHdr)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, spkiHash, spkiHashLen) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, extWrap.data, extWrap.len) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdFinal(md, entryHash, &entryHashLen) != CRYPT_SUCCESS) {
        goto CLEANUP;
    }

    /* Build CosignedSubtree message and sign with Ed25519 MTC CA key */
    uint8_t logId[40];
    if (caIdLen + 2u > sizeof(logId) || logNum == 0u || logNum >= 0x80u) {
        goto CLEANUP;
    }
    (void)memcpy(logId, caId, caIdLen);
    logId[caIdLen] = 0x00u;
    logId[caIdLen + 1u] = (uint8_t)logNum;
    char caName[128], logOrigin[128];
    uint32_t caNameLen = 0, logOriginLen = 0;
    if (!TlsMtcAppendRelOidText(caId, caIdLen, caName, sizeof(caName), &caNameLen) ||
        !TlsMtcAppendRelOidText(logId, caIdLen + 2u, logOrigin, sizeof(logOrigin), &logOriginLen)) {
        goto CLEANUP;
    }
    uint8_t cosignMsg[512];
    uint32_t off = 0;
    (void)memcpy(cosignMsg + off, cosignLabel, sizeof(cosignLabel));
    off += sizeof(cosignLabel);
    cosignMsg[off++] = (uint8_t)caNameLen;
    (void)memcpy(cosignMsg + off, caName, caNameLen);
    off += caNameLen;
    BSL_Uint64ToByte(0u, cosignMsg + off);
    off += 8u;
    cosignMsg[off++] = (uint8_t)logOriginLen;
    (void)memcpy(cosignMsg + off, logOrigin, logOriginLen);
    off += logOriginLen;
    BSL_Uint64ToByte(idx, cosignMsg + off);
    off += 8u;
    BSL_Uint64ToByte(idx + 1u, cosignMsg + off);
    off += 8u;
    (void)memcpy(cosignMsg + off, entryHash, entryHashLen);
    off += entryHashLen;

    uint8_t caSig[128];
    uint32_t caSigLen = sizeof(caSig);
    if (CRYPT_EAL_PkeySign(mtcCaKey, CRYPT_MD_SHA512, cosignMsg, off, caSig, &caSigLen) != CRYPT_SUCCESS) {
        goto CLEANUP;
    }

    /* Encode MTCProof for [idx, idx+1) with 1 cosignature */
    uint8_t proof[256];
    uint32_t pOff = 0;
    proof[pOff++] = 0x00u;
    proof[pOff++] = 0x00u; /* extensions len = 0 */
    BSL_Uint48ToByte(idx, proof + pOff);
    pOff += 6u;
    BSL_Uint48ToByte(idx + 1u, proof + pOff);
    pOff += 6u;
    proof[pOff++] = 0x00u;
    proof[pOff++] = 0x00u; /* inclusion_proof len = 0 */
    uint32_t sigsLen = 1u + caIdLen + 2u + caSigLen;
    BSL_Uint24ToByte(sigsLen, proof + pOff);
    pOff += 3u;
    proof[pOff++] = (uint8_t)caIdLen;
    (void)memcpy(proof + pOff, caId, caIdLen);
    pOff += caIdLen;
    BSL_Uint16ToByte((uint16_t)caSigLen, proof + pOff);
    pOff += 2u;
    (void)memcpy(proof + pOff, caSig, caSigLen);
    pOff += caSigLen;

    uint8_t zeroUnused = 0;
    if (!TlsMtcDerAppendRaw(&bitStr, &zeroUnused, 1u) || !TlsMtcDerAppendRaw(&bitStr, proof, pOff) ||
        !TlsMtcDerAppendRaw(&certBody, tbs.data, tbs.len) ||
        !TlsMtcDerAppendRaw(&certBody, mtcAlgDer, sizeof(mtcAlgDer)) ||
        !TlsMtcDerAppendTlv(&certBody, BSL_ASN1_TAG_BITSTRING, bitStr.data, bitStr.len) ||
        !TlsMtcDerAppendTlv(&certDer, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, certBody.data, certBody.len)) {
        goto CLEANUP;
    }
    BSL_Buffer enc = {certDer.data, certDer.len};
    if (HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &enc, &cert) != HITLS_PKI_SUCCESS) {
        goto CLEANUP;
    }
    *certOut = cert;
    *keyOut = key;
    cert = NULL;
    key = NULL;
    ok = true;

CLEANUP:
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_MdFreeCtx(md);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_SAL_FREE(spki.data);
    TlsMtcDerFree(&serialTlv);
    TlsMtcDerFree(&atv);
    TlsMtcDerFree(&rdn);
    TlsMtcDerFree(&rdnSet);
    TlsMtcDerFree(&issuer);
    TlsMtcDerFree(&extSeq);
    TlsMtcDerFree(&extWrap);
    TlsMtcDerFree(&tbsBody);
    TlsMtcDerFree(&tbs);
    TlsMtcDerFree(&bitStr);
    TlsMtcDerFree(&certBody);
    TlsMtcDerFree(&certDer);
    return ok;
}
#endif /* HITLS_TLS_MTC */

/** @
* @test     SDV_TLS13_MTC_STRICT_RESUME_THREE_MODES_T52_001
* @title    Verify Phase 5 T5.2 ON same-profile strict three-mode TLS 1.3 resumption (X.509, standalone, landmark).
* @precon   HITLS_TLS_MTC enabled.
* @brief    1. Configure server with real CA-signed X.509, verifiable standalone MTC, and verifiable landmark MTC
*              (all with SAN DNS:mtc.example.test) and ticket support.
*           2. Configure client with strict verification (verifyNone=false), X.509 CA, hostname mtc.example.test,
*              and MTC trust store snapshot (CA + trusted subtree).
*           3. Complete initial strict handshake, read NewSessionTicket, round-trip HITLS_SESS_Encode/Decode, and resume
*              for all three modes (X.509 fallback, standalone MTC, landmark MTC).
* @expect   Both initial and resumed handshakes pass strict verification, both sides report reused=true on resumption,
*           HITLS_GetVerifyResult == HITLS_SUCCESS is preserved, and HITLS_GetMtcNegotiatedInfo matches T5.1.
@ */
/* BEGIN_CASE */
void SDV_TLS13_MTC_STRICT_RESUME_THREE_MODES_T52_001(void)
{
#if !defined(HITLS_TLS_MTC) || !defined(HITLS_CRYPTO_ED25519) || !defined(HITLS_CRYPTO_ECDSA) || \
    !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA512)
    SKIP_TEST();
#else
    static const uint8_t caId[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
    static const uint8_t lmAnchor[] = {0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x01, 0x01, 0x2a};
    static const uint8_t saPat[] = {0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e, 0x03, 0x03, 0x01,
                                    0x01, 0x03, 0x03, 0x02, 0x02, 0x00, 0x80, 0x00, 0x80};
    static const uint8_t lmPat[] = {0x82, 0xdb, 0x4e, 0x82, 0xdb, 0x4e, 0x03, 0x03, 0x01,
                                    0x01, 0x03, 0x03, 0x02, 0x02, 0x01, 0x01, 0x2a, 0x80};
    static const uint8_t reqMiss[] = {0x03, 0x09, 0x09, 0x09};
    static const uint8_t reqCa[] = {0x06, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
    static const uint8_t reqLm[] = {0x09, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2a};

    HITLS_Config *sCfg = NULL, *cCfg = NULL;
    FRAME_LinkObj *client = NULL, *server = NULL;
    CRYPT_EAL_PkeyCtx *x509CaKey = NULL, *x509LeafKey = NULL, *mtcCaKey = NULL;
    CRYPT_EAL_PkeyCtx *saKey = NULL, *lmKey = NULL;
    HITLS_X509_Cert *x509LeafCert = NULL, *saCert = NULL, *lmCert = NULL;
    HITLS_MTC_TrustStore *mtcStore = NULL;
    HITLS_Session *session = NULL, *decodedSess = NULL;
    uint8_t *encBuf = NULL;
    uint32_t encLen = 0;
    TlsMtcDerBuf x509CaDer = {0};
    uint8_t lmRootHash[64];
    uint32_t lmRootHashLen = sizeof(lmRootHash);

    FRAME_Init();

    ASSERT_TRUE(TlsMtcBuildX509CaAndLeaf(&x509CaKey, &x509CaDer, &x509LeafCert, &x509LeafKey));
    mtcCaKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(mtcCaKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(mtcCaKey), CRYPT_SUCCESS);

    ASSERT_TRUE(
        TlsMtcBuildVerifiableStandaloneCert(mtcCaKey, caId, sizeof(caId), (UINT64_C(1) << 48) | 1u, &saCert, &saKey));
    ASSERT_TRUE(BuildVerifiableLandmarkMtcCertEx(CRYPT_ECC_NISTP256, CRYPT_MD_SHA256, (UINT64_C(1) << 48) | 0u, caId,
                                                 sizeof(caId), &lmCert, &lmKey, lmRootHash, &lmRootHashLen));

    uint8_t saProps[128], lmProps[128];
    uint32_t saPropsLen = TlsMtcBuildPropsBlob(caId, sizeof(caId), saPat, sizeof(saPat), saProps, sizeof(saProps));
    uint32_t lmPropsLen =
        TlsMtcBuildPropsBlob(lmAnchor, sizeof(lmAnchor), lmPat, sizeof(lmPat), lmProps, sizeof(lmProps));
    ASSERT_TRUE(saPropsLen > 0u && lmPropsLen > 0u);

    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetTicketNums(sCfg, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, x509LeafCert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, x509LeafKey, true), HITLS_SUCCESS);
    ASSERT_EQ(
        HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, saCert, saKey, saProps, saPropsLen, true),
        HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, lmKey, lmProps, lmPropsLen, true),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);

    /* mode 0 = X.509 fallback, mode 1 = standalone MTC, mode 2 = landmark MTC */
    for (int mode = 0; mode < 3; mode++) {
        cCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(cCfg != NULL);
        ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, false), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_LoadVerifyBuffer(cCfg, x509CaDer.data, x509CaDer.len, TLS_PARSE_FORMAT_ASN1),
                  HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetHost(cCfg, "mtc.example.test"), HITLS_SUCCESS);

        mtcStore = HITLS_MTC_TrustStoreNew();
        ASSERT_TRUE(mtcStore != NULL);
        ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(mtcStore, caId, sizeof(caId), CRYPT_MD_SHA256, mtcCaKey, 0, 0),
                  HITLS_PKI_SUCCESS);
        ASSERT_EQ(
            HITLS_MTC_TrustStoreAddTrustedSubtree(mtcStore, caId, sizeof(caId), 1u, 0u, 1u, lmRootHash, lmRootHashLen),
            HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore), HITLS_SUCCESS);
        HITLS_MTC_TrustStoreFree(mtcStore);
        mtcStore = NULL;

        if (mode == 0) {
            ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqMiss, sizeof(reqMiss)), HITLS_SUCCESS);
        } else if (mode == 1) {
            ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCa, sizeof(reqCa)), HITLS_SUCCESS);
        } else {
            ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqLm, sizeof(reqLm)), HITLS_SUCCESS);
        }

        /* 1. Strict initial handshake */
        client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
        server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
        ASSERT_TRUE(client != NULL && server != NULL);
        ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

        bool expectMtc = (mode == 1 || mode == 2);
        bool expectLm = (mode == 2);
        HITLS_ERROR verifyRes = HITLS_INTERNAL_EXCEPTION;
        bool reusedC = true, reusedS = true;
        bool useMtc = false, useLandmark = false;
        ASSERT_EQ(HITLS_GetVerifyResult(client->ssl, &verifyRes), HITLS_SUCCESS);
        ASSERT_EQ((int32_t)verifyRes, HITLS_SUCCESS);
        ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &reusedC), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_IsSessionReused(server->ssl, &reusedS), HITLS_SUCCESS);
        ASSERT_EQ(reusedC, false);
        ASSERT_EQ(reusedS, false);
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, expectMtc);
        ASSERT_EQ(useLandmark, expectLm);
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(client->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, expectMtc);
        ASSERT_EQ(useLandmark, false);

        /* Receive NewSessionTicket and serialize/deserialize session via public API */
        uint8_t dummy[1] = {0};
        uint32_t rLen = 0;
        ASSERT_EQ(HITLS_Read(client->ssl, dummy, sizeof(dummy), &rLen), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
        session = HITLS_GetDupSession(client->ssl);
        ASSERT_TRUE(session != NULL);
        ASSERT_TRUE(HITLS_SESS_HasTicket(session));

        uint32_t usedLen = 0;
        encLen = 0;
        ASSERT_EQ(HITLS_SESS_Encode(session, NULL, 0, &encLen), HITLS_SUCCESS);
        ASSERT_TRUE(encLen > 0u);
        encBuf = (uint8_t *)BSL_SAL_Malloc(encLen);
        ASSERT_TRUE(encBuf != NULL);
        ASSERT_EQ(HITLS_SESS_Encode(session, encBuf, encLen, &usedLen), HITLS_SUCCESS);
        ASSERT_EQ(usedLen, encLen);
        ASSERT_EQ(HITLS_SESS_Decode(&decodedSess, encBuf, encLen), HITLS_SUCCESS);
        ASSERT_TRUE(decodedSess != NULL);
        BSL_SAL_ClearFree(encBuf, encLen);
        encBuf = NULL;
        encLen = 0;
        HITLS_SESS_Free(session);
        session = NULL;

        FRAME_FreeLink(client);
        FRAME_FreeLink(server);
        client = NULL;
        server = NULL;

        /* 2. Resumed handshake with decoded session */
        client = FRAME_CreateLinkBase(cCfg, BSL_UIO_TCP, false);
        server = FRAME_CreateLinkBase(sCfg, BSL_UIO_TCP, false);
        ASSERT_TRUE(client != NULL && server != NULL);
        useMtc = true;
        useLandmark = true;
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(client->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, false);
        ASSERT_EQ(useLandmark, false);
        ASSERT_EQ(HITLS_SetSession(client->ssl, decodedSess), HITLS_SUCCESS);
        ASSERT_EQ(FRAME_CreateConnection(client, server, false, HS_STATE_BUTT), HITLS_SUCCESS);

        reusedC = false;
        reusedS = false;
        verifyRes = HITLS_INTERNAL_EXCEPTION;
        ASSERT_EQ(HITLS_IsSessionReused(client->ssl, &reusedC), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_IsSessionReused(server->ssl, &reusedS), HITLS_SUCCESS);
        ASSERT_EQ(reusedC, true);
        ASSERT_EQ(reusedS, true);
        ASSERT_EQ(HITLS_GetVerifyResult(client->ssl, &verifyRes), HITLS_SUCCESS);
        ASSERT_EQ((int32_t)verifyRes, HITLS_SUCCESS);
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(server->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, expectMtc);
        ASSERT_EQ(useLandmark, expectLm);
        ASSERT_EQ(HITLS_GetMtcNegotiatedInfo(client->ssl, &useMtc, &useLandmark), HITLS_SUCCESS);
        ASSERT_EQ(useMtc, expectMtc);
        ASSERT_EQ(useLandmark, false);

        HITLS_SESS_Free(decodedSess);
        decodedSess = NULL;
        FRAME_FreeLink(client);
        FRAME_FreeLink(server);
        client = NULL;
        server = NULL;
        HITLS_CFG_FreeConfig(cCfg);
        cCfg = NULL;
    }

EXIT:
    BSL_SAL_ClearFree(encBuf, encLen);
    encBuf = NULL;
    encLen = 0;
    HITLS_SESS_Free(decodedSess);
    HITLS_SESS_Free(session);
    HITLS_MTC_TrustStoreFree(mtcStore);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(sCfg);
    HITLS_X509_CertFree(x509LeafCert);
    HITLS_X509_CertFree(saCert);
    HITLS_X509_CertFree(lmCert);
    CRYPT_EAL_PkeyFreeCtx(x509CaKey);
    CRYPT_EAL_PkeyFreeCtx(x509LeafKey);
    CRYPT_EAL_PkeyFreeCtx(mtcCaKey);
    CRYPT_EAL_PkeyFreeCtx(saKey);
    CRYPT_EAL_PkeyFreeCtx(lmKey);
    TlsMtcDerFree(&x509CaDer);
#endif
}
/* END_CASE */
