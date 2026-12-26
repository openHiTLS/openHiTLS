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

/* INCLUDE_BASE ../consistency/tls12/test_suite_tls12_consistency_rfc5246_malformed_msg */
/* BEGIN_HEADER */

#include "securec.h"
#include "bsl_bytes.h"
#include "bsl_sal.h"
#include "hitls_error.h"
#include "tls.h"
#include "bsl_uio.h"
#include "rec.h"
#include "crypt.h"
#include "rec_conn.h"
#include "record.h"
#include "bsl_uio.h"
#include "hitls.h"
#include "frame_tls.h"
#include "cert_callback.h"
#include "hitls_alpn.h"
/* END_HEADER */

/* UserData structure transferred from the server to the alpnCb callback */

static uint8_t S_parsedList[100];
static uint32_t S_parsedListLen;
static TlsAlpnExtCtx alpnServerCtx = {0};

static uint8_t C_parsedList[100];
static uint32_t C_parsedListLen;

static int32_t ConfigAlpn(HITLS_Config *tlsConfig, char *AlpnList, bool isCient)
{

    int32_t ret;
    char defaultAlpnList[] = "http/1.1,spdy/1,spdy/2,spdy/3";
    char *pAlpnList = NULL;
    uint32_t AlpnListLen = 0;
    if (AlpnList != NULL){
        pAlpnList = AlpnList;
        AlpnListLen = strlen(pAlpnList);
    } else {
        pAlpnList = defaultAlpnList;
        AlpnListLen = strlen(pAlpnList);
    }

    /* client set alpn */
    if (isCient) {
        ret = ExampleAlpnParseProtocolList(C_parsedList, &C_parsedListLen, (uint8_t *)pAlpnList, AlpnListLen);
        ASSERT_EQ(ret, HITLS_SUCCESS);
        ret = HITLS_CFG_SetAlpnProtos(tlsConfig, C_parsedList, C_parsedListLen);
        ASSERT_EQ(ret, HITLS_SUCCESS);
    /* server set alpn and alpnSelectCb */
    } else {
        ret = ExampleAlpnParseProtocolList(S_parsedList, &S_parsedListLen, (uint8_t *)pAlpnList, AlpnListLen);
        ASSERT_EQ(ret, HITLS_SUCCESS);
        alpnServerCtx = (TlsAlpnExtCtx){ S_parsedList, S_parsedListLen };
        ret = HITLS_CFG_SetAlpnProtosSelectCb(tlsConfig, ExampleAlpnCbForLlt, &alpnServerCtx);
        ASSERT_EQ(ret, HITLS_SUCCESS);
    }
EXIT:
    return ret;
}

/**
 * @test UT_TLS_ALPN_PARSE_PROTO_FUNC_TC001
 * @title  ALPN function test
 * @precon  nan
 * @brief   server set alpn and alpn callback，client set alpn. The server supports the protocol configured on
            the client .Expect result 1
 * @expect  1. server returns the protocol supported by the client
*/
/* BEGIN_CASE */
void UT_TLS_ALPN_PARSE_PROTO_FUNC_TC001(int version)
{
    FRAME_Init();
    RegDefaultMemCallback();
    HITLS_Config *s_config = NULL;
    HITLS_Config *c_config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;

    if (version == HITLS_VERSION_TLS12) {
        c_config = HITLS_CFG_NewTLS12Config();
        s_config = HITLS_CFG_NewTLS12Config();
    } else if (version == HITLS_VERSION_TLS13) {
        c_config = HITLS_CFG_NewTLS13Config();
        s_config = HITLS_CFG_NewTLS13Config();
    }
    ASSERT_TRUE(c_config != NULL);
    ASSERT_TRUE(s_config != NULL);

    uint16_t groups[] = {HITLS_EC_GROUP_SECP256R1};
    uint16_t signAlgs[] = {CERT_SIG_SCHEME_RSA_PKCS1_SHA256, CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256};
    HITLS_CFG_SetGroups(c_config, groups, sizeof(groups) / sizeof(uint16_t));
    HITLS_CFG_SetSignature(c_config, signAlgs, sizeof(signAlgs) / sizeof(uint16_t));

    HITLS_CFG_SetGroups(s_config, groups, sizeof(groups) / sizeof(uint16_t));
    HITLS_CFG_SetSignature(s_config, signAlgs, sizeof(signAlgs) / sizeof(uint16_t));
    ConfigAlpn(s_config, NULL, false);
    ConfigAlpn(c_config, NULL, true);

    client = FRAME_CreateLink(c_config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);

    server = FRAME_CreateLink(s_config, BSL_UIO_TCP);
    ASSERT_TRUE(server != NULL);

    int32_t ret;
    // Error stack exists
    ret = FRAME_CreateConnection(client, server, true, HS_STATE_BUTT);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    HITLS_Ctx *clientTlsCtx = FRAME_GetTlsCtx(client);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);

    uint8_t *clientAlpnProtosname = NULL;
    uint32_t clientAlpnProtosnameLen = 0;
    HITLS_GetSelectedAlpnProto(clientTlsCtx, &clientAlpnProtosname, &clientAlpnProtosnameLen);
    ASSERT_TRUE(memcmp(clientAlpnProtosname, "http/1.1", 8) == 0);
    ASSERT_TRUE(clientAlpnProtosnameLen == 8);

    uint8_t *serverAlpnProtosname = NULL;
    uint32_t serverAlpnProtosnameLen = 0;
    HITLS_GetSelectedAlpnProto(serverTlsCtx, &serverAlpnProtosname, &serverAlpnProtosnameLen);
    ASSERT_TRUE(memcmp(serverAlpnProtosname, "http/1.1", 8) == 0);
    ASSERT_TRUE(serverAlpnProtosnameLen == 8);

EXIT:
    HITLS_CFG_FreeConfig(s_config);
    HITLS_CFG_FreeConfig(c_config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/**
 * @test UT_TLS_ALPN_PARSE_PROTO_FUNC_TC002
 * @precon nan
 * @brief Negotiate long ALPN lists and protocol names over TLS 1.2 and TLS 1.3.
 * @expect Both peers select the server's protocol without length truncation.
 */
/* BEGIN_CASE */
void UT_TLS_ALPN_PARSE_PROTO_FUNC_TC002(int version, int protocolLen, int protocolCount)
{
    FRAME_Init();
    RegDefaultMemCallback();
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    uint8_t protocols[512] = {0};
    uint32_t entryLen = (uint32_t)protocolLen + 1;
    uint32_t listLen = entryLen * (uint32_t)protocolCount;
    uint8_t *selected = NULL;
    uint32_t selectedLen = 0;

    ASSERT_TRUE(protocolLen > 0 && protocolLen <= UINT8_MAX);
    ASSERT_TRUE(protocolCount > 0 && listLen <= sizeof(protocols));
    for (int i = 0; i < protocolCount; i++) {
        protocols[i * entryLen] = (uint8_t)protocolLen;
        (void)memset(protocols + i * entryLen + 1, 'a' + i, protocolLen);
    }
    TlsAlpnExtCtx serverAlpn = {protocols + listLen - entryLen, entryLen};
    config = (version == HITLS_VERSION_TLS12) ? HITLS_CFG_NewTLS12Config() : HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(HITLS_CFG_SetAlpnProtos(config, protocols, listLen), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetAlpnProtosSelectCb(config, ExampleAlpnCbForLlt, &serverAlpn), HITLS_SUCCESS);
    client = FRAME_CreateLink(config, BSL_UIO_TCP);
    server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    HITLS_GetSelectedAlpnProto(client->ssl, &selected, &selectedLen);
    ASSERT_EQ(selectedLen, protocolLen);
    ASSERT_COMPARE("selected ALPN", selected, selectedLen, serverAlpn.serverAlpnList + 1, (uint32_t)protocolLen);
    HITLS_GetSelectedAlpnProto(server->ssl, &selected, &selectedLen);
    ASSERT_EQ(selectedLen, protocolLen);
    ASSERT_COMPARE("selected ALPN", selected, selectedLen, serverAlpn.serverAlpnList + 1, (uint32_t)protocolLen);

EXIT:
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/**
 * @test UT_TLS_ALPN_PARSE_PROTO_FUNC_TC003
 * @precon nan
 * @brief Send a valid ALPN list whose extension length exceeds the uint16 limit.
 * @expect ClientHello packing returns HITLS_INTERNAL_EXCEPTION.
 */
/* BEGIN_CASE */
void UT_TLS_ALPN_PARSE_PROTO_FUNC_TC003(int version, int listLen)
{
    FRAME_Init();
    RegDefaultMemCallback();
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    uint8_t *protocols = BSL_SAL_Malloc(listLen);
    ASSERT_TRUE(protocols != NULL);
    for (int i = 0; i < listLen;) {
        uint8_t protocolLen = (listLen - i == 3) ? 2 : 1;
        protocols[i++] = protocolLen;
        (void)memset(protocols + i, 'a', protocolLen);
        i += protocolLen;
    }
    config = (version == HITLS_VERSION_TLS12) ? HITLS_CFG_NewTLS12Config() : HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(HITLS_CFG_SetAlpnProtos(config, protocols, listLen), HITLS_SUCCESS);
    client = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_INTERNAL_EXCEPTION);

EXIT:
    BSL_SAL_FREE(protocols);
    FRAME_FreeLink(client);
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/**
 * @test UT_TLS_ALPN_SELECT_FUNC_TC001
 * @title  HITLS_SelectAlpnProtocol function test
 * @precon  nan
 * @brief  server set alpn, client set alpn. The server supports the protocol configured on the client .Expect result 1.
 * @expect  1. cmp out with "http/1.1", outLen is 8.
*/
/* BEGIN_CASE */
void UT_TLS_ALPN_SELECT_FUNC_TC001()
{
    const char *clientAlpnList = "\x06spdy/3\x08http/1.1";
    const char *serverAlpnList = "\x08http/1.1\x06spdy/3";
    uint8_t *out = NULL;
    uint8_t outLen = 0;

    int32_t ret = HITLS_SelectAlpnProtocol(&out, &outLen, (const uint8_t *)serverAlpnList, strlen(serverAlpnList),
        (const uint8_t *)clientAlpnList, strlen(clientAlpnList));
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(outLen, 8);
    ASSERT_TRUE(memcmp(out, "http/1.1", 8) == 0);

EXIT:
    return;
}
/* END_CASE */

/**
 * @test UT_TLS_ALPN_SELECT_FUNC_TC002
 * @title  HITLS_SelectAlpnProtocol function test
 * @precon  nan
 * @brief  server set alpn, client set alpn. The server supports the protocol configured on the client .Expect result 1.
 * @expect  1. cmp out with "http/1.1", outLen is 8.
*/
/* BEGIN_CASE */
void UT_TLS_ALPN_SELECT_FUNC_TC002(
    int serverAlpnLen, Hex *serverAlpnList, int clientAlpnLen, Hex *clientAlpnList, int expectedRet, Hex *expectedOut)
{
    uint8_t *out = NULL;
    uint8_t outLen = 0;
    uint8_t *tempClientAlpn = clientAlpnList->x;
    uint32_t tempClientAlpnLen = clientAlpnLen;
    uint8_t *tempServerAlpn = serverAlpnList->x;
    uint32_t tempServerAlpnLen = serverAlpnLen;

    if (serverAlpnLen == -1) {
        tempServerAlpn = NULL;
        tempServerAlpnLen = 0;
    }
    if (clientAlpnLen == -1) {
        tempClientAlpn = NULL;
        tempClientAlpnLen = 0;
    }

    int32_t ret = HITLS_SelectAlpnProtocol(&out, &outLen, (const uint8_t *)tempServerAlpn, tempServerAlpnLen,
        (const uint8_t *)tempClientAlpn, tempClientAlpnLen);
    ASSERT_EQ(ret, expectedRet);
    ASSERT_EQ(outLen, expectedOut->len);
    ASSERT_TRUE(memcmp(out, expectedOut->x, expectedOut->len) == 0);

EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_TLS12_ALPN_RENEGOTIATION_FUNC_TC001
 * @precon Both peers support TLS 1.2 renegotiation.
 * @brief Renegotiate after selecting ALPN in the initial handshake.
 * @expect Both peers omit ALPN and retain the selected protocol.
 */
/* BEGIN_CASE */
void SDV_TLS12_ALPN_RENEGOTIATION_FUNC_TC001(int clientInitiated)
{
#if !defined(HITLS_TLS_PROTO_TLS12) || !defined(HITLS_TLS_FEATURE_RENEGOTIATION)
    (void)clientInitiated;
    SKIP_TEST();
#else
    FRAME_Init();
    RegDefaultMemCallback();
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(ConfigAlpn(config, "spdy", true), HITLS_SUCCESS);
    ASSERT_EQ(ConfigAlpn(config, "spdy", false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRenegotiationSupport(config, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientRenegotiateSupport(config, true), HITLS_SUCCESS);
    client = FRAME_CreateLink(config, BSL_UIO_TCP);
    server = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    uint8_t *selected = NULL;
    uint32_t selectedLen = 0;
    ASSERT_EQ(HITLS_GetSelectedAlpnProto(client->ssl, &selected, &selectedLen), HITLS_SUCCESS);
    ASSERT_COMPARE("initial ALPN", selected, selectedLen, "spdy", 4);
    if (clientInitiated) {
        ASSERT_EQ(HITLS_Renegotiate(client->ssl), HITLS_SUCCESS);
        ASSERT_EQ(FRAME_CreateRenegotiationState(client, server, true, TRY_RECV_SERVER_HELLO), HITLS_SUCCESS);
        ASSERT_TRUE(client->ssl->hsCtx != NULL && server->ssl->hsCtx != NULL);
        ASSERT_TRUE(!client->ssl->hsCtx->extFlag.haveAlpn);
        ASSERT_TRUE(!server->ssl->hsCtx->extFlag.haveAlpn);
        ASSERT_EQ(FRAME_CreateRenegotiation(client, server), HITLS_SUCCESS);
    } else {
        ASSERT_EQ(HITLS_Renegotiate(server->ssl), HITLS_SUCCESS);
        ASSERT_EQ(FRAME_CreateRenegotiationServer(server, client), HITLS_SUCCESS);
    }

    HITLS_Ctx *peers[] = {client->ssl, server->ssl};
    for (size_t i = 0; i < sizeof(peers) / sizeof(peers[0]); i++) {
        uint32_t count = 0;
        ASSERT_EQ(HITLS_ClearRenegotiationNum(peers[i], &count), HITLS_SUCCESS);
        ASSERT_EQ(count, 1);
        ASSERT_EQ(HITLS_GetSelectedAlpnProto(peers[i], &selected, &selectedLen), HITLS_SUCCESS);
        ASSERT_COMPARE("ALPN after renegotiation", selected, selectedLen, "spdy", 4);
    }

EXIT:
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(config);
#endif
}
/* END_CASE */
