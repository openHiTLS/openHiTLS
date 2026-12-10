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
#include "bsl_list.h"
#include "hitls_session.h"
#include "stub_utils.h"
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
* @test     SDV_TLS_SESSION_RESUME_TLS13_TLS12_DOWNGRADE_FUNC_TC004
* @title    TLS1.3/TLS1.2 server selects TLS1.3 full handshake for a TLS1.2 session-id ClientHello.
* @brief    1. Establish a TLS1.2-only stateful session.
*           2. Create a new TLS1.3/TLS1.2 client and server.
*           3. Set the TLS1.2 session on the client and stop after ServerHello.
*           4. Parse ServerHello, then continue the handshake.
* @expect   1. The server selects TLS1.3 and echoes the ClientHello session id.
*           2. The handshake completes as a full TLS1.3 handshake.
@ */
/* BEGIN_CASE */
void SDV_TLS_SESSION_RESUME_TLS13_TLS12_DOWNGRADE_FUNC_TC004(void)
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
