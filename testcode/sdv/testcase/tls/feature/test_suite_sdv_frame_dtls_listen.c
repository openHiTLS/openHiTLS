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

#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#endif
#include "bsl_bytes.h"
#include "bsl_err.h"
#include "bsl_errno.h"
#include "bsl_sal.h"
#include "sal_net.h"
#include "uio_abstraction.h"
#include "uio_base.h"
#include "hitls.h"
#include "hitls_config.h"
#include "hitls_cookie.h"
#include "hitls_error.h"
#include "tls.h"
#include "frame_tls.h"
#include "frame_link.h"
#include "frame_io.h"
#include "simulate_io.h"
#include "common_func.h"
#include "alert.h"
#include "rec.h"
#include "rec_header.h"
#include "record.h"
#include "hs.h"
#include "hs_ctx.h"
#include "hs_common.h"
#include "hs_msg.h"

#define LISTEN_DGRAM_SIZE      4096u
#define LISTEN_CLIENT_PORT     4433u
#define LISTEN_HMAC_COOKIE_LEN 32u
#define LISTEN_SMALL_MTU       300u
#define LISTEN_LARGE_MTU       16384u
#define LISTEN_FRAGMENT_SEQ_GAP 16u
/* Offset of the handshake message body in an epoch-0 DTLS record. */
#define LISTEN_HS_HEADER_LEN (REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_MSG_HEADER_SIZE)
/* Fields needed to check or split a plaintext DTLS handshake message. */
typedef struct {
    uint16_t recVersion;
    uint64_t recSeq;
    uint32_t recLen;
    uint8_t hsType;
    uint32_t hsLen;
    uint16_t msgSeq;
    uint32_t fragOffset;
    uint32_t fragLen;
    const uint8_t *hsBody;
} DtlsHandshakeHeader;

/* Where the variable parts of a ClientHello are in a datagram that carries the whole message */
typedef struct {
    uint32_t cookieOffset; /* legacy_cookie */
    uint32_t cookieLen;
    uint32_t suitesOffset; /* cipher_suites, behind their length */
    uint32_t suitesLen;
} ListenClientHelloLayout;

typedef struct {
    uint32_t offset;
    uint8_t value;
} ListenPatch;

static struct sockaddr_storage g_listenPeerAddr;
static uint32_t g_listenPeerAddrLen = 0;
static bool g_listenPeerAddrFail = false;

static const uint8_t g_listenAppCookie[] = {0x61, 0x70, 0x70, 0x2d, 0x63, 0x6f, 0x6f,
                                            0x6b, 0x69, 0x65, 0x2d, 0x30, 0x31};
static uint32_t g_listenAppCookieGenCnt = 0;
static uint32_t g_listenAppCookieVerifyCnt = 0;
static bool g_listenAppCookieReject = false;

/* The frame uio has no peer: the address that the cookie is bound to is given by the test. */
static int32_t ListenUioCtrl(BSL_UIO *uio, int32_t cmd, int32_t larg, void *param)
{
    if (cmd == BSL_UIO_GET_PEER_IP_ADDR) {
        if (g_listenPeerAddrFail || param == NULL || larg < (int32_t)g_listenPeerAddrLen) {
            return BSL_UIO_FAIL;
        }
        memcpy(param, &g_listenPeerAddr, g_listenPeerAddrLen);
        return BSL_SUCCESS;
    }
    return FRAME_Ctrl(uio, cmd, larg, param);
}

static void ListenSetPeerV4(uint32_t ip, uint16_t port)
{
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(ip);
    memset(&g_listenPeerAddr, 0, sizeof(g_listenPeerAddr));
    memcpy(&g_listenPeerAddr, &addr, sizeof(addr));
    g_listenPeerAddrLen = sizeof(addr);
    g_listenPeerAddrFail = false;
}

static void ListenSetPeerV6(uint8_t lastByte, uint16_t port)
{
    struct sockaddr_in6 addr = {0};
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(port);
    addr.sin6_addr.s6_addr[0] = 0x20;
    addr.sin6_addr.s6_addr[1] = 0x01;
    addr.sin6_addr.s6_addr[15] = lastByte;
    memset(&g_listenPeerAddr, 0, sizeof(g_listenPeerAddr));
    memcpy(&g_listenPeerAddr, &addr, sizeof(addr));
    g_listenPeerAddrLen = sizeof(addr);
    g_listenPeerAddrFail = false;
}

static int32_t ListenAppCookieGenCb(HITLS_Ctx *ctx, uint8_t *cookie, uint32_t *cookieLen)
{
    (void)ctx;
    if (cookie == NULL || cookieLen == NULL || *cookieLen < sizeof(g_listenAppCookie)) {
        return HITLS_COOKIE_GENERATE_ERROR;
    }
    memcpy(cookie, g_listenAppCookie, sizeof(g_listenAppCookie));
    *cookieLen = sizeof(g_listenAppCookie);
    g_listenAppCookieGenCnt++;
    return HITLS_COOKIE_GENERATE_SUCCESS;
}

static int32_t ListenAppCookieVerifyCb(HITLS_Ctx *ctx, const uint8_t *cookie, uint32_t cookieLen)
{
    (void)ctx;
    g_listenAppCookieVerifyCnt++;
    if (!g_listenAppCookieReject && cookieLen == sizeof(g_listenAppCookie) &&
        memcmp(cookie, g_listenAppCookie, sizeof(g_listenAppCookie)) == 0) {
        return HITLS_COOKIE_VERIFY_SUCCESS;
    }
    return HITLS_COOKIE_VERIFY_ERROR;
}

static FRAME_LinkObj *CreateListenServer(HITLS_Config *config)
{
    FRAME_LinkObj *server = FRAME_CreateLink(config, BSL_UIO_UDP);
    if (server != NULL) {
        server->io->method.uioCtrl = ListenUioCtrl;
    }
    return server;
}

static bool ParseDtlsHandshakeHeader(const uint8_t *buf, uint32_t len, DtlsHandshakeHeader *info)
{
    memset(info, 0, sizeof(DtlsHandshakeHeader));
    if (len < LISTEN_HS_HEADER_LEN || buf[0] != REC_TYPE_HANDSHAKE ||
        BSL_ByteToUint16(&buf[REC_DTLS_RECORD_EPOCH_OFFSET]) != 0) {
        return false;
    }
    info->recVersion = BSL_ByteToUint16(&buf[1]);
    info->recSeq = BSL_ByteToUint48(&buf[REC_DTLS_RECORD_EPOCH_OFFSET + sizeof(uint16_t)]);
    info->recLen = BSL_ByteToUint16(&buf[REC_DTLS_RECORD_LENGTH_OFFSET]);
    if (info->recLen > len - REC_DTLS_RECORD_HEADER_LEN) {
        return false;
    }
    const uint8_t *recBody = &buf[REC_DTLS_RECORD_HEADER_LEN];
    if (info->recLen < DTLS_HS_MSG_HEADER_SIZE) {
        return false;
    }
    info->hsType = recBody[0];
    info->hsLen = BSL_ByteToUint24(&recBody[DTLS_HS_MSGLEN_ADDR]);
    info->msgSeq = BSL_ByteToUint16(&recBody[DTLS_HS_MSGSEQ_ADDR]);
    info->fragOffset = BSL_ByteToUint24(&recBody[DTLS_HS_FRAGMENT_OFFSET_ADDR]);
    info->fragLen = BSL_ByteToUint24(&recBody[DTLS_HS_FRAGMENT_LEN_ADDR]);
    info->hsBody = &recBody[DTLS_HS_MSG_HEADER_SIZE];
    return info->fragLen <= info->recLen - DTLS_HS_MSG_HEADER_SIZE;
}

/* A plaintext handshake message of epoch 0 that is carried whole, with the given sequence numbers */
static bool CheckHandshakeHeader(const uint8_t *buf, uint32_t len, HS_MsgType type, uint64_t recSeq, uint16_t msgSeq)
{
    DtlsHandshakeHeader info = {0};
    return ParseDtlsHandshakeHeader(buf, len, &info) &&
           info.hsType == type && info.recSeq == recSeq && info.msgSeq == msgSeq && info.fragOffset == 0 &&
           info.fragLen == info.hsLen;
}

static bool GetClientHelloLayout(const uint8_t *datagram, uint32_t len, ListenClientHelloLayout *layout)
{
    uint32_t offset = LISTEN_HS_HEADER_LEN + sizeof(uint16_t) + HS_RANDOM_SIZE;
    if (offset >= len) {
        return false;
    }
    offset += sizeof(uint8_t) + datagram[offset];
    if (offset >= len) {
        return false;
    }
    layout->cookieLen = datagram[offset];
    layout->cookieOffset = offset + sizeof(uint8_t);
    offset = layout->cookieOffset + layout->cookieLen;
    if (offset + sizeof(uint16_t) > len) {
        return false;
    }
    layout->suitesLen = BSL_ByteToUint16(&datagram[offset]);
    layout->suitesOffset = offset + sizeof(uint16_t);
    return layout->suitesLen <= len - layout->suitesOffset;
}

/* A datagram that carries the bytes [fragOffset, fragOffset + fragLen) of the handshake message of a datagram that
 * carries the whole message */
static bool MakeClientHelloFragment(const uint8_t *datagram, uint32_t len, uint32_t fragOffset, uint32_t fragLen,
                               uint64_t recSeq, uint8_t *out, uint32_t *outLen)
{
    DtlsHandshakeHeader info = {0};
    if (!ParseDtlsHandshakeHeader(datagram, len, &info) || info.fragOffset != 0 ||
        info.fragLen != info.hsLen || fragLen > info.hsLen || fragOffset > info.hsLen - fragLen) {
        return false;
    }
    memcpy(out, datagram, LISTEN_HS_HEADER_LEN);
    BSL_Uint48ToByte(recSeq, &out[REC_DTLS_RECORD_EPOCH_OFFSET + sizeof(uint16_t)]);
    BSL_Uint16ToByte((uint16_t)(DTLS_HS_MSG_HEADER_SIZE + fragLen), &out[REC_DTLS_RECORD_LENGTH_OFFSET]);
    BSL_Uint24ToByte(fragOffset, &out[REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_FRAGMENT_OFFSET_ADDR]);
    BSL_Uint24ToByte(fragLen, &out[REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_FRAGMENT_LEN_ADDR]);
    memcpy(&out[LISTEN_HS_HEADER_LEN], &info.hsBody[fragOffset], fragLen);
    *outLen = LISTEN_HS_HEADER_LEN + fragLen;
    return true;
}

/* The datagram is consumed without a reply and without a result for the application. */
static bool CheckListenDropsDatagram(FRAME_LinkObj *server, BSL_SAL_SockAddr addr, uint8_t *datagram, uint32_t len)
{
    FrameUioUserData *io = BSL_UIO_GetUserData(server->io);
    return FRAME_TransportRecMsg(server->io, datagram, len) == HITLS_SUCCESS &&
           HITLS_Listen(server->ssl, addr) == HITLS_REC_NORMAL_RECV_BUF_EMPTY &&
           io->sndMsg.len == 0 && io->recMsg.len == 0 && !server->ssl->isDtlsListen &&
           !ALERT_GetFlag(server->ssl);
}

static int32_t CheckApplicationData(FRAME_LinkObj *client, FRAME_LinkObj *server)
{
    uint8_t appData[] = "stateless listen application data";
    uint8_t readBuf[sizeof(appData)] = {0};
    uint32_t writeLen = 0;
    uint32_t readLen = 0;
    int32_t ret = HITLS_Write(client->ssl, appData, sizeof(appData), &writeLen);
    if (ret != HITLS_SUCCESS || writeLen != sizeof(appData)) {
        return (ret == HITLS_SUCCESS) ? HITLS_INTERNAL_EXCEPTION : ret;
    }
    ret = FRAME_TrasferMsgBetweenLink(client, server);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ret = HITLS_Read(server->ssl, readBuf, sizeof(readBuf), &readLen);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    return (readLen == sizeof(appData) && memcmp(readBuf, appData, sizeof(appData)) == 0) ? HITLS_SUCCESS :
                                                                                            HITLS_INTERNAL_EXCEPTION;
}

#ifdef HITLS_TLS_FEATURE_CLIENT_HELLO_CB
static int32_t ListenClientHelloCb(HITLS_Ctx *ctx, int32_t *alert, void *arg)
{
    (void)ctx;
    (void)alert;
    (*(uint32_t *)arg)++;
    return HITLS_CLIENT_HELLO_SUCCESS;
}
#endif

#ifdef HITLS_TLS_FEATURE_FLIGHT
static int32_t ListenBusyWrite(BSL_UIO *uio, const void *buf, uint32_t len, uint32_t *written)
{
    (void)uio;
    (void)buf;
    (void)len;
    *written = 0;
    return BSL_SUCCESS;
}
#endif

/* END_HEADER */

/** @
 * @test SDV_TLS_DTLS_LISTEN_DTLS12_FUNC_TC001
 * @precon DTLS 1.2 client and UDP listener.
 * @brief 1. Call Listen with an empty receive buffer, then send the initial ClientHello.
 *        2. Resend the same initial ClientHello and compare both HelloVerifyRequest messages.
 *        3. Deliver HVR to the client and send its cookie-bearing ClientHello to Listen.
 *        4. Complete Accept, transfer application data and optionally renegotiate.
 * @expect 1. Empty input returns RECV_BUF_EMPTY; HVR has the initial record and handshake sequence numbers.
 *         2. The retransmission receives the same HVR; the listener remains ready for ClientHello.
 *         3. Listen succeeds, returns the peer address, sends no ServerHello, and has not invoked the callback.
 *         4. ServerHello uses the accepted ClientHello sequence numbers; handshake and data transfer succeed
 *         and the callback runs once if enabled. Renegotiation succeeds with cookie exchange enabled.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_DTLS12_FUNC_TC001(int renegotiate)
{
#ifndef HITLS_TLS_FEATURE_RENEGOTIATION
    if (renegotiate) {
        SKIP_TEST();
    }
#endif
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;
    DtlsHandshakeHeader clientHello = {0};
    DtlsHandshakeHeader reply = {0};
    uint8_t datagram[LISTEN_DGRAM_SIZE] = {0};
    uint8_t hvr[LISTEN_DGRAM_SIZE] = {0};
    uint8_t replyBuf[LISTEN_DGRAM_SIZE] = {0};
    uint32_t len = 0;
    uint32_t hvrLen = 0;
    uint32_t replyLen = 0;

    FRAME_Init();
    ListenSetPeerV4(0xC0A80001u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
    if (renegotiate) {
        ASSERT_EQ(HITLS_CFG_SetDtlsCookieExchangeSupport(config, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRenegotiationSupport(config, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetClientRenegotiateSupport(config, true), HITLS_SUCCESS);
    }
#endif
#ifdef HITLS_TLS_FEATURE_CLIENT_HELLO_CB
    uint32_t calls = 0;
    ASSERT_EQ(HITLS_CFG_SetClientHelloCb(config, ListenClientHelloCb, &calls), HITLS_SUCCESS);
#endif
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    server = CreateListenServer(config);
    ASSERT_TRUE(server != NULL);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);

    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(server->ssl->isDtlsListen == false);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(client->io, datagram, sizeof(datagram), &len), HITLS_SUCCESS);
    ASSERT_TRUE(len != 0);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(datagram, len, &clientHello));
    ASSERT_EQ(clientHello.hsType, CLIENT_HELLO);
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, datagram, len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, hvr, sizeof(hvr), &hvrLen), HITLS_SUCCESS);
    ASSERT_TRUE(CheckHandshakeHeader(hvr, hvrLen, HELLO_VERIFY_REQUEST, clientHello.recSeq, clientHello.msgSeq));
    ASSERT_EQ(hvrLen, LISTEN_HS_HEADER_LEN + sizeof(uint16_t) + sizeof(uint8_t) + LISTEN_HMAC_COOKIE_LEN);
    ASSERT_EQ(hvr[LISTEN_HS_HEADER_LEN + sizeof(uint16_t)], LISTEN_HMAC_COOKIE_LEN);
    ASSERT_EQ(BSL_ByteToUint16(&hvr[LISTEN_HS_HEADER_LEN]), HITLS_VERSION_DTLS10);
    ASSERT_TRUE(server->ssl->isDtlsListen == false);
    ASSERT_TRUE(server->ssl->negotiatedInfo.cookie == NULL);
    ASSERT_EQ(server->ssl->negotiatedInfo.version, 0);
    ASSERT_EQ(server->ssl->hsCtx->state, TRY_RECV_CLIENT_HELLO);
#ifdef HITLS_TLS_FEATURE_ANTI_REPLAY
    ASSERT_TRUE(!RecAntiReplayCheck(&server->ssl->recCtx->readStates.currentState->window, clientHello.recSeq));
#endif

    ASSERT_EQ(FRAME_TransportRecMsg(server->io, datagram, len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, replyBuf, sizeof(replyBuf), &replyLen), HITLS_SUCCESS);
    ASSERT_EQ(replyLen, hvrLen);
    ASSERT_EQ(memcmp(replyBuf, hvr, hvrLen), 0);

    ASSERT_EQ(FRAME_TransportRecMsg(client->io, hvr, hvrLen), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->recMsg.msg, serverIo->recMsg.len, &clientHello));
    ASSERT_EQ(clientHello.hsType, CLIENT_HELLO);
    uint64_t secondRecSeq = clientHello.recSeq;
    uint16_t secondMsgSeq = clientHello.msgSeq;
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);
#ifdef HITLS_TLS_FEATURE_ANTI_REPLAY
    ASSERT_TRUE(RecAntiReplayCheck(&server->ssl->recCtx->readStates.currentState->window, secondRecSeq));
#endif
    ASSERT_TRUE(memcmp(clientAddr, &g_listenPeerAddr, g_listenPeerAddrLen) == 0);
    ASSERT_EQ(serverIo->sndMsg.len, 0);
#ifdef HITLS_TLS_FEATURE_CLIENT_HELLO_CB
    ASSERT_EQ(calls, 0);
#endif
    ASSERT_TRUE(server->ssl->isDtlsListen == false);

    int32_t ret = HITLS_Accept(server->ssl);
    ASSERT_TRUE(ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->sndMsg.msg, serverIo->sndMsg.len, &reply));
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    ASSERT_EQ(reply.hsType, SERVER_HELLO);
    ASSERT_TRUE(reply.recSeq == secondRecSeq);
    ASSERT_EQ(reply.msgSeq, secondMsgSeq);

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(client, server), HITLS_SUCCESS);
#ifdef HITLS_TLS_FEATURE_CLIENT_HELLO_CB
    ASSERT_EQ(calls, 1);
#endif
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
    if (renegotiate) {
        ASSERT_TRUE(server->ssl->negotiatedInfo.cookie == NULL);
        ASSERT_EQ(server->ssl->negotiatedInfo.cookieSize, 0);
        ASSERT_EQ(client->ssl->negotiatedInfo.cookieSize, LISTEN_HMAC_COOKIE_LEN);
        ASSERT_EQ(HITLS_Renegotiate(client->ssl), HITLS_SUCCESS);
        ASSERT_EQ(client->ssl->state, CM_STATE_RENEGOTIATION);
        ASSERT_EQ(FRAME_CreateRenegotiation(client, server), HITLS_SUCCESS);
        ASSERT_EQ(CheckApplicationData(client, server), HITLS_SUCCESS);
    }
#endif

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    SAL_SockAddrFree(clientAddr);
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_DTLS12_FUNC_TC002
 * @precon DTLS 1.2 client and UDP listener with the default cookie implementation.
 * @brief 1. Exchange CH1 and HVR to obtain the cookie-bearing CH2.
 *        2. Copy CH2 three times, changing one byte of the cookie, random, or cipher suites in each copy.
 *        3. Deliver the first replacement HVR to the original client and send its new CH3.
 *        4. Call Accept and complete the handshake.
 * @expect 1. Every changed CH2 produces another HVR with the corresponding record and handshake sequence
 *         numbers.
 *         2. CH3 has message sequence 2 and passes Listen.
 *         3. Accept sends ServerHello with matching sequence numbers; handshake and application data succeed.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_DTLS12_FUNC_TC002(void)
{
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;
    DtlsHandshakeHeader clientHello = {0};
    DtlsHandshakeHeader reply = {0};
    ListenClientHelloLayout layout = {0};
    uint8_t datagram[LISTEN_DGRAM_SIZE] = {0};
    uint8_t crafted[LISTEN_DGRAM_SIZE] = {0};
    uint8_t hvr[LISTEN_DGRAM_SIZE] = {0};
    uint8_t replyBuf[LISTEN_DGRAM_SIZE] = {0};
    uint32_t len = 0;
    uint32_t hvrLen = 0;
    uint32_t replyLen = 0;

    FRAME_Init();
    ListenSetPeerV4(0xC0A80002u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    server = CreateListenServer(config);
    ASSERT_TRUE(server != NULL);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->recMsg.msg, serverIo->recMsg.len, &clientHello));
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->sndMsg.msg, serverIo->sndMsg.len, &reply));
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    ASSERT_EQ(reply.hsType, HELLO_VERIFY_REQUEST);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(client->io, datagram, sizeof(datagram), &len), HITLS_SUCCESS);
    ASSERT_TRUE(len != 0);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(datagram, len, &clientHello));
    ASSERT_TRUE(GetClientHelloLayout(datagram, len, &layout));
    ASSERT_EQ(layout.cookieLen, LISTEN_HMAC_COOKIE_LEN);
    ASSERT_TRUE(clientHello.msgSeq == 1);

    memcpy(crafted, datagram, len);
    crafted[layout.cookieOffset] ^= 0x01;
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, crafted, len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, hvr, sizeof(hvr), &hvrLen), HITLS_SUCCESS);
    ASSERT_TRUE(CheckHandshakeHeader(hvr, hvrLen, HELLO_VERIFY_REQUEST, clientHello.recSeq, clientHello.msgSeq));

    memcpy(crafted, datagram, len);
    crafted[LISTEN_HS_HEADER_LEN + sizeof(uint16_t)] ^= 0x01;
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, crafted, len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, replyBuf, sizeof(replyBuf), &replyLen), HITLS_SUCCESS);
    ASSERT_TRUE(CheckHandshakeHeader(replyBuf, replyLen, HELLO_VERIFY_REQUEST, clientHello.recSeq, clientHello.msgSeq));

    memcpy(crafted, datagram, len);
    crafted[layout.suitesOffset] ^= 0x01;
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, crafted, len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, replyBuf, sizeof(replyBuf), &replyLen), HITLS_SUCCESS);
    ASSERT_TRUE(CheckHandshakeHeader(replyBuf, replyLen, HELLO_VERIFY_REQUEST, clientHello.recSeq, clientHello.msgSeq));

    ASSERT_EQ(FRAME_TransportRecMsg(client->io, hvr, hvrLen), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->recMsg.msg, serverIo->recMsg.len, &clientHello));
    ASSERT_EQ(clientHello.hsType, CLIENT_HELLO);
    ASSERT_TRUE(clientHello.msgSeq == 2);
    uint64_t thirdRecSeq = clientHello.recSeq;
    uint16_t thirdMsgSeq = clientHello.msgSeq;
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);

    int32_t ret = HITLS_Accept(server->ssl);
    ASSERT_TRUE(ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->sndMsg.msg, serverIo->sndMsg.len, &reply));
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    ASSERT_EQ(reply.hsType, SERVER_HELLO);
    ASSERT_TRUE(reply.recSeq == thirdRecSeq);
    ASSERT_EQ(reply.msgSeq, thirdMsgSeq);

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(client, server), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    SAL_SockAddrFree(clientAddr);
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_DTLS12_FUNC_TC003
 * @precon DTLS 1.2 or DTLCP client and UDP listener, using the default cookie.
 * @brief 1. Split CH1 immediately after the cipher suites; deliver its tail first, then the first fragment.
 *        2. Construct a first fragment cut inside the cipher suite list and deliver it to Listen.
 *        3. Deliver HVR to the client, obtain CH2 and repeat the incomplete-first-fragment check.
 *        4. Deliver the complete cookie-bearing first fragment of CH2 and call Accept without its tail.
 *        5. Deliver the remaining fragment; for the tamper vector, overlap the cookie and modify one byte.
 * @expect 1. The tail and incomplete first fragments are discarded with an empty reassembly queue; the valid
 *         CH1 prefix produces HVR.
 *         2. Listen accepts the valid CH2 prefix, returns the peer address, and retains it for Accept.
 *         3. Accept waits for the remainder without sending ServerHello.
 *         4. The normal tail completes the handshake and application data transfer; the modified cookie
 *         produces another HVR.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_DTLS12_FUNC_TC003(int dtlcp, int tamper)
{
#ifndef HITLS_TLS_PROTO_DTLCP11
    if (dtlcp) {
        SKIP_TEST();
    }
#endif
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;
    DtlsHandshakeHeader clientHello = {0};
    DtlsHandshakeHeader reply = {0};
    ListenClientHelloLayout layout = {0};
    uint8_t datagram[LISTEN_DGRAM_SIZE] = {0};
    uint8_t first[LISTEN_DGRAM_SIZE] = {0};
    uint8_t second[LISTEN_DGRAM_SIZE] = {0};
    uint8_t hvr[LISTEN_DGRAM_SIZE] = {0};
    uint8_t replyBuf[LISTEN_DGRAM_SIZE] = {0};
    uint32_t len = 0;
    uint32_t firstLen = 0;
    uint32_t secondLen = 0;
    uint32_t hvrLen = 0;
    uint32_t replyLen = 0;

    FRAME_Init();
    ListenSetPeerV4(0xC0A80003u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);

#ifdef HITLS_TLS_PROTO_DTLCP11
    if (dtlcp) {
        config = HITLS_CFG_NewDTLCPConfig();
        ASSERT_TRUE(config != NULL);
        client = FRAME_CreateTLCPLink(config, BSL_UIO_UDP, true);
        server = FRAME_CreateTLCPLink(config, BSL_UIO_UDP, false);
    } else
#endif
    {
        config = HITLS_CFG_NewDTLS12Config();
        ASSERT_TRUE(config != NULL);
        client = FRAME_CreateLink(config, BSL_UIO_UDP);
        server = FRAME_CreateLink(config, BSL_UIO_UDP);
    }
    ASSERT_TRUE(client != NULL && server != NULL);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);
    server->io->method.uioCtrl = ListenUioCtrl;
    if (dtlcp) {
        ASSERT_EQ(HITLS_SetMtu(client->ssl, LISTEN_LARGE_MTU), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_SetMtu(server->ssl, LISTEN_LARGE_MTU), HITLS_SUCCESS);
    }

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(client->io, datagram, sizeof(datagram), &len), HITLS_SUCCESS);
    ASSERT_TRUE(len != 0);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(datagram, len, &clientHello));
    ASSERT_TRUE(GetClientHelloLayout(datagram, len, &layout));
    /* CH1: split after the cipher suites, then send the tail before the first fragment. */
    uint32_t bodyLen = layout.suitesOffset + layout.suitesLen - LISTEN_HS_HEADER_LEN;
    ASSERT_TRUE(MakeClientHelloFragment(datagram, len, 0, bodyLen, clientHello.recSeq, first, &firstLen));
    ASSERT_TRUE(MakeClientHelloFragment(datagram, len, bodyLen, clientHello.hsLen - bodyLen, clientHello.recSeq + 1, second,
                                   &secondLen));

    ASSERT_TRUE(CheckListenDropsDatagram(server, clientAddr, second, secondLen));
    ASSERT_TRUE(HS_ReassQueueIsEmpty(server->ssl));

    ASSERT_EQ(FRAME_TransportRecMsg(server->io, first, firstLen), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, hvr, sizeof(hvr), &hvrLen), HITLS_SUCCESS);
    ASSERT_TRUE(CheckHandshakeHeader(hvr, hvrLen, HELLO_VERIFY_REQUEST, clientHello.recSeq, clientHello.msgSeq));

    /* CH1: the first fragment ends inside the cipher suite vector. */
    bodyLen = layout.suitesOffset + sizeof(uint16_t) - LISTEN_HS_HEADER_LEN;
    ASSERT_TRUE(MakeClientHelloFragment(datagram, len, 0, bodyLen, clientHello.recSeq, first, &firstLen));
    ASSERT_TRUE(CheckListenDropsDatagram(server, clientAddr, first, firstLen));
    ASSERT_TRUE(HS_ReassQueueIsEmpty(server->ssl));

    /* CH2: deliver HVR to the client to generate a ClientHello with a valid cookie. */
    ASSERT_EQ(FRAME_TransportRecMsg(client->io, hvr, hvrLen), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(client->io, datagram, sizeof(datagram), &len), HITLS_SUCCESS);
    ASSERT_TRUE(len != 0);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(datagram, len, &clientHello));
    ASSERT_TRUE(GetClientHelloLayout(datagram, len, &layout));
    ASSERT_EQ(layout.cookieLen, LISTEN_HMAC_COOKIE_LEN);

    bodyLen = layout.suitesOffset + sizeof(uint16_t) - LISTEN_HS_HEADER_LEN;
    ASSERT_TRUE(MakeClientHelloFragment(datagram, len, 0, bodyLen, clientHello.recSeq, first, &firstLen));
    ASSERT_TRUE(CheckListenDropsDatagram(server, clientAddr, first, firstLen));
    ASSERT_TRUE(HS_ReassQueueIsEmpty(server->ssl));

    /* CH2: deliver the first fragment containing all default cookie MAC fields. */
    bodyLen = layout.suitesOffset + layout.suitesLen - LISTEN_HS_HEADER_LEN;
    ASSERT_TRUE(MakeClientHelloFragment(datagram, len, 0, bodyLen, clientHello.recSeq, first, &firstLen));
    uint32_t secondOffset = tamper ? layout.cookieOffset - LISTEN_HS_HEADER_LEN : bodyLen;
    ASSERT_TRUE(MakeClientHelloFragment(datagram, len, secondOffset, clientHello.hsLen - secondOffset,
                                   clientHello.recSeq + LISTEN_FRAGMENT_SEQ_GAP, second, &secondLen));
    if (tamper) {
        second[LISTEN_HS_HEADER_LEN] ^= 1;
    }
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, first, firstLen), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);
#ifdef HITLS_TLS_FEATURE_ANTI_REPLAY
    ASSERT_TRUE(RecAntiReplayCheck(&server->ssl->recCtx->readStates.currentState->window, clientHello.recSeq));
#endif
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, replyBuf, sizeof(replyBuf), &replyLen), HITLS_SUCCESS);
    ASSERT_EQ(replyLen, 0);
    ASSERT_TRUE(memcmp(clientAddr, &g_listenPeerAddr, g_listenPeerAddrLen) == 0);
    ASSERT_EQ(server->ssl->hsCtx->state, TRY_RECV_CLIENT_HELLO);
    ASSERT_TRUE(!HS_ReassQueueIsEmpty(server->ssl));
    ASSERT_EQ(HITLS_Accept(server->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(serverIo->sndMsg.len, 0);

    /* Accept receives the rest of CH2; the overlap variant changes a cookie byte. */
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, second, secondLen), HITLS_SUCCESS);
    int32_t ret = HITLS_Accept(server->ssl);
    ASSERT_TRUE(ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->sndMsg.msg, serverIo->sndMsg.len, &reply));
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    if (tamper) {
        ASSERT_EQ(reply.hsType, HELLO_VERIFY_REQUEST);
        goto EXIT;
    }
    ASSERT_EQ(reply.hsType, SERVER_HELLO);
    ASSERT_TRUE(reply.recSeq == clientHello.recSeq);
    ASSERT_EQ(reply.msgSeq, clientHello.msgSeq);

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(client, server), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    SAL_SockAddrFree(clientAddr);
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_DTLS12_FUNC_TC004
 * @precon DTLS 1.2 listener with application cookie generation and verification callbacks.
 * @brief 1. Send CH1 and inspect the cookie returned by the generation callback.
 *        2. Configure the verification callback to reject CH2 and send that ClientHello.
 *        3. Allow verification and deliver the next ClientHello, then call Accept.
 * @expect 1. HVR contains the application cookie; generation is called once and verification is not yet called.
 *         2. Rejection produces another HVR and invokes the expected callbacks.
 *         3. Listen accepts the new CH; Accept verifies the full message again and completes handshake and data
 *         transfer.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_DTLS12_FUNC_TC004(void)
{
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;
    DtlsHandshakeHeader clientHello = {0};
    DtlsHandshakeHeader reply = {0};

    FRAME_Init();
    g_listenAppCookieGenCnt = 0;
    g_listenAppCookieVerifyCnt = 0;
    g_listenAppCookieReject = false;
    ListenSetPeerV4(0xC0A80004u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(HITLS_CFG_SetCookieGenCb(config, ListenAppCookieGenCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCookieVerifyCb(config, ListenAppCookieVerifyCb), HITLS_SUCCESS);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    server = CreateListenServer(config);
    ASSERT_TRUE(server != NULL);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->recMsg.msg, serverIo->recMsg.len, &clientHello));
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->sndMsg.msg, serverIo->sndMsg.len, &reply));
    ASSERT_EQ(reply.hsType, HELLO_VERIFY_REQUEST);
    ASSERT_EQ(reply.fragLen, sizeof(uint16_t) + sizeof(uint8_t) + sizeof(g_listenAppCookie));
    ASSERT_EQ(reply.hsBody[sizeof(uint16_t)], sizeof(g_listenAppCookie));
    ASSERT_EQ(memcmp(reply.hsBody + sizeof(uint16_t) + sizeof(uint8_t), g_listenAppCookie,
        sizeof(g_listenAppCookie)), 0);
    ASSERT_EQ(g_listenAppCookieGenCnt, 1);
    ASSERT_EQ(g_listenAppCookieVerifyCnt, 0);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);

    g_listenAppCookieReject = true;
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->recMsg.msg, serverIo->recMsg.len, &clientHello));
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(g_listenAppCookieGenCnt, 2);
    ASSERT_EQ(g_listenAppCookieVerifyCnt, 1);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->sndMsg.msg, serverIo->sndMsg.len, &reply));
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    ASSERT_EQ(reply.hsType, HELLO_VERIFY_REQUEST);
    ASSERT_TRUE(reply.recSeq == clientHello.recSeq);
    ASSERT_EQ(reply.msgSeq, clientHello.msgSeq);

    g_listenAppCookieReject = false;
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->recMsg.msg, serverIo->recMsg.len, &clientHello));
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);
    ASSERT_EQ(g_listenAppCookieGenCnt, 2);
    ASSERT_EQ(g_listenAppCookieVerifyCnt, 2);

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(client, server), HITLS_SUCCESS);
    ASSERT_EQ(g_listenAppCookieGenCnt, 2);
    ASSERT_EQ(g_listenAppCookieVerifyCnt, 3);

EXIT:
    g_listenAppCookieGenCnt = 0;
    g_listenAppCookieVerifyCnt = 0;
    g_listenAppCookieReject = false;
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    SAL_SockAddrFree(clientAddr);
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_VERSION_FUNC_TC003
 * @precon DTLS 1.3-only server context with UDP UIO.
 * @brief 1. Call HITLS_Listen with a valid address output buffer and no incoming datagram.
 * @expect 1. HITLS_UNSUPPORT_TLS_VERSION is returned.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_VERSION_FUNC_TC003(void)
{
#ifdef HITLS_TLS_PROTO_DTLS13
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewDTLS13Config();
    FRAME_LinkObj *server = CreateListenServer(config);
    BSL_SAL_SockAddr addr = NULL;
    ASSERT_TRUE(server != NULL);
    ASSERT_EQ(SAL_SockAddrNew(&addr), BSL_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, addr), HITLS_UNSUPPORT_TLS_VERSION);
EXIT:
    SAL_SockAddrFree(addr);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(config);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_VERSION_FUNC_TC004
 * @precon Both client and server enable DTLS 1.2 and DTLS 1.3 using a shared configuration.
 * @brief 1. Set a single ECDHE group so the initial ClientHello fits a datagram.
 *        2. Exchange CH1, HVR and CH2 through Listen without manually disabling DTLS 1.3.
 *        3. Check the listener version mask and min/max, then complete Accept.
 * @expect 1. Listen disables DTLS 1.3 on the server connection while retaining its origin mask and the shared
 *         configuration.
 *         2. Both peers negotiate DTLS 1.2 and application data is transferred successfully.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_VERSION_FUNC_TC004(void)
{
#ifdef HITLS_TLS_PROTO_DTLS13
    FRAME_Init();
    HITLS_Config *config = HITLS_CFG_NewDTLSConfig();
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr addr = NULL;
    uint16_t version = 0;
    uint16_t groups[] = {HITLS_EC_GROUP_SECP256R1};
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(HITLS_CFG_SetGroups(config, groups, sizeof(groups) / sizeof(groups[0])), HITLS_SUCCESS);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    server = CreateListenServer(config);
    ASSERT_TRUE(client != NULL && server != NULL);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);
    ASSERT_EQ(SAL_SockAddrNew(&addr), BSL_SUCCESS);
    ListenSetPeerV4(0xC0A80204u, LISTEN_CLIENT_PORT);

    TLS_Config *tlsConfig = &server->ssl->config.tlsConfig;
    uint32_t versions = tlsConfig->version;
    uint32_t originVersions = tlsConfig->originVersionMask;
    ASSERT_TRUE(IS_SUPPORT_DTLS12(versions) && IS_SUPPORT_DTLS13(versions));
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, addr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(serverIo->sndMsg.len >= LISTEN_HS_HEADER_LEN);
    ASSERT_EQ(serverIo->sndMsg.msg[REC_DTLS_RECORD_HEADER_LEN], HELLO_VERIFY_REQUEST);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, addr), HITLS_SUCCESS);
    ASSERT_EQ(tlsConfig->version, versions & ~DTLS13_VERSION_BIT);
    ASSERT_EQ(tlsConfig->originVersionMask, originVersions);
    ASSERT_EQ(tlsConfig->minVersion, HITLS_VERSION_DTLS12);
    ASSERT_EQ(tlsConfig->maxVersion, HITLS_VERSION_DTLS12);
    ASSERT_EQ(config->version, versions);
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(client, server), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetNegotiatedVersion(client->ssl, &version), HITLS_SUCCESS);
    ASSERT_EQ(version, HITLS_VERSION_DTLS12);
    ASSERT_EQ(HITLS_GetNegotiatedVersion(server->ssl, &version), HITLS_SUCCESS);
    ASSERT_EQ(version, HITLS_VERSION_DTLS12);
EXIT:
    SAL_SockAddrFree(addr);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(config);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_VERSION_FUNC_TC005
 * @precon DTLCP client and either a DTLCP-only or mixed DTLS/DTLCP UDP server.
 * @brief 1. Use a large MTU to keep the DTLCP certificate message in one FRAME datagram.
 *        2. Send CH1, inspect HVR, deliver it to the client, and send CH2 with the cookie.
 *        3. Complete the handshake with Accept.
 * @expect 1. CH1 and HVR use the DTLCP record version; HVR body version and both sequence numbers are correct.
 *         2. Listen accepts CH2; DTLCP is negotiated and application data is transferred.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_VERSION_FUNC_TC005(int mixed)
{
#ifndef HITLS_TLS_PROTO_DTLCP11
    (void)mixed;
    SKIP_TEST();
#else
    HITLS_Config *clientConfig = NULL;
    HITLS_Config *serverConfig = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;
    DtlsHandshakeHeader clientHello = {0};
    DtlsHandshakeHeader reply = {0};
    uint16_t version = 0;

    FRAME_Init();
    ListenSetPeerV4(0xC0A80205u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);

    clientConfig = HITLS_CFG_NewDTLCPConfig();
    ASSERT_TRUE(clientConfig != NULL);
    serverConfig = mixed ? HITLS_CFG_NewDTLSConfig() : HITLS_CFG_NewDTLCPConfig();
    ASSERT_TRUE(serverConfig != NULL);
    client = FRAME_CreateTLCPLink(clientConfig, BSL_UIO_UDP, true);
    ASSERT_TRUE(client != NULL);
    server = FRAME_CreateTLCPLink(serverConfig, BSL_UIO_UDP, false);
    ASSERT_TRUE(server != NULL);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);
    server->io->method.uioCtrl = ListenUioCtrl;
    /* The Certificate message of DTLCP carries two certificates. It must fit the one datagram of the frame uio. */
    ASSERT_EQ(HITLS_SetMtu(client->ssl, LISTEN_LARGE_MTU), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMtu(server->ssl, LISTEN_LARGE_MTU), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->recMsg.msg, serverIo->recMsg.len, &clientHello));
    ASSERT_EQ(clientHello.recVersion, HITLS_VERSION_TLCP_DTLCP11);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->sndMsg.msg, serverIo->sndMsg.len, &reply));
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    ASSERT_EQ(reply.hsType, HELLO_VERIFY_REQUEST);
    ASSERT_EQ(reply.recVersion, HITLS_VERSION_TLCP_DTLCP11);
    ASSERT_EQ(BSL_ByteToUint16(reply.hsBody), HITLS_VERSION_TLCP_DTLCP11);
    ASSERT_TRUE(reply.recSeq == clientHello.recSeq);
    ASSERT_EQ(reply.msgSeq, clientHello.msgSeq);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->recMsg.msg, serverIo->recMsg.len, &clientHello));
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);

    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(client, server), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetNegotiatedVersion(server->ssl, &version), HITLS_SUCCESS);
    ASSERT_EQ(version, HITLS_VERSION_TLCP_DTLCP11);

EXIT:
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    SAL_SockAddrFree(clientAddr);
#endif /* HITLS_TLS_PROTO_DTLCP11 */
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC001
 * @precon DTLS 1.2 client and UDP listener; the client produces a valid initial ClientHello.
 * @brief 1. Copy the datagram and alter record type, version, epoch, handshake type, fragment offset, or
 *        session ID length.
 *        2. Send truncated datagrams, garbage, and records with invalid length fields.
 *        3. Corrupt the handshake fragment lengths and cipher suite vector length.
 *        4. Send the original unmodified ClientHello.
 * @expect 1. All malformed or unrelated records are consumed without a reply or successful Listen result.
 *         2. The listener remains in TRY_RECV_CLIENT_HELLO and the valid datagram receives HVR.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC001(void)
{
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;
    DtlsHandshakeHeader clientHello = {0};
    ListenClientHelloLayout layout = {0};
    uint8_t datagram[LISTEN_DGRAM_SIZE] = {0};
    uint8_t crafted[LISTEN_DGRAM_SIZE] = {0};
    uint8_t replyBuf[LISTEN_DGRAM_SIZE] = {0};
    uint32_t len = 0;
    uint32_t replyLen = 0;
    uint8_t *hsHeader = &crafted[REC_DTLS_RECORD_HEADER_LEN];
    const ListenPatch patches[] = {
        {0, REC_TYPE_ALERT},
        {0, REC_TYPE_CHANGE_CIPHER_SPEC},
        {0, REC_TYPE_APP},
        {0, 0xFF},
        {1, 0x03},
        {REC_DTLS_RECORD_EPOCH_OFFSET + 1, 0x01},
        {REC_DTLS_RECORD_HEADER_LEN, SERVER_HELLO},
        {REC_DTLS_RECORD_HEADER_LEN, FINISHED},
        {REC_DTLS_RECORD_HEADER_LEN, HELLO_REQUEST},
        {REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_FRAGMENT_OFFSET_ADDR + 2, 0x01},
        {LISTEN_HS_HEADER_LEN + sizeof(uint16_t) + HS_RANDOM_SIZE, TLS_HS_MAX_SESSION_ID_SIZE + 1},
    };

    FRAME_Init();
    ListenSetPeerV4(0xC0A80301u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    server = CreateListenServer(config);
    ASSERT_TRUE(server != NULL);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(client->io, datagram, sizeof(datagram), &len), HITLS_SUCCESS);
    ASSERT_TRUE(len != 0);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(datagram, len, &clientHello));
    ASSERT_EQ(clientHello.fragLen, clientHello.hsLen);
    ASSERT_TRUE(GetClientHelloLayout(datagram, len, &layout));

    for (uint32_t i = 0; i < sizeof(patches) / sizeof(patches[0]); i++) {
        memcpy(crafted, datagram, len);
        crafted[patches[i].offset] = patches[i].value;
        ASSERT_TRUE(CheckListenDropsDatagram(server, clientAddr, crafted, len));
    }

    /* Datagrams that end before the record does */
    const uint32_t lengths[] = {1, REC_DTLS_RECORD_HEADER_LEN, LISTEN_HS_HEADER_LEN, len - 1};
    for (uint32_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        ASSERT_TRUE(CheckListenDropsDatagram(server, clientAddr, datagram, lengths[i]));
    }
    memset(crafted, 0xFF, LISTEN_SMALL_MTU);
    ASSERT_TRUE(CheckListenDropsDatagram(server, clientAddr, crafted, LISTEN_SMALL_MTU));

    /* Record length: empty, shorter than the header of a handshake message, longer than the datagram */
    const uint32_t recordLengths[] = {0, DTLS_HS_MSG_HEADER_SIZE, clientHello.recLen + 1};
    for (uint32_t i = 0; i < sizeof(recordLengths) / sizeof(recordLengths[0]); i++) {
        memcpy(crafted, datagram, len);
        BSL_Uint16ToByte((uint16_t)recordLengths[i], &crafted[REC_DTLS_RECORD_LENGTH_OFFSET]);
        ASSERT_TRUE(CheckListenDropsDatagram(server, clientAddr, crafted, len));
    }

    /* Fragment length: empty, longer than the message, longer than the record */
    memcpy(crafted, datagram, len);
    BSL_Uint24ToByte(0, &hsHeader[DTLS_HS_FRAGMENT_LEN_ADDR]);
    ASSERT_TRUE(CheckListenDropsDatagram(server, clientAddr, crafted, len));
    memcpy(crafted, datagram, len);
    BSL_Uint24ToByte(clientHello.hsLen - 1, &hsHeader[DTLS_HS_MSGLEN_ADDR]);
    ASSERT_TRUE(CheckListenDropsDatagram(server, clientAddr, crafted, len));
    memcpy(crafted, datagram, len);
    BSL_Uint24ToByte(clientHello.hsLen + 1, &hsHeader[DTLS_HS_MSGLEN_ADDR]);
    BSL_Uint24ToByte(clientHello.hsLen + 1, &hsHeader[DTLS_HS_FRAGMENT_LEN_ADDR]);
    ASSERT_TRUE(CheckListenDropsDatagram(server, clientAddr, crafted, len));

    /* Cipher suites: odd length, empty */
    memcpy(crafted, datagram, len);
    BSL_Uint16ToByte((uint16_t)(layout.suitesLen + 1), &crafted[layout.suitesOffset - sizeof(uint16_t)]);
    ASSERT_TRUE(CheckListenDropsDatagram(server, clientAddr, crafted, len));
    memcpy(crafted, datagram, len);
    BSL_Uint16ToByte(0, &crafted[layout.suitesOffset - sizeof(uint16_t)]);
    ASSERT_TRUE(CheckListenDropsDatagram(server, clientAddr, crafted, len));
#ifdef HITLS_BSL_ERR
    ASSERT_EQ(BSL_ERR_PeekLastError(), HITLS_PARSE_INVALID_MSG_LEN);
#endif

    ASSERT_EQ(server->ssl->hsCtx->state, TRY_RECV_CLIENT_HELLO);
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, datagram, len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
#ifdef HITLS_BSL_ERR
    ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
#endif
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, replyBuf, sizeof(replyBuf), &replyLen), HITLS_SUCCESS);
    ASSERT_TRUE(CheckHandshakeHeader(replyBuf, replyLen, HELLO_VERIFY_REQUEST,
        BSL_ByteToUint48(datagram + REC_DTLS_RECORD_EPOCH_OFFSET + sizeof(uint16_t)),
        BSL_ByteToUint16(datagram + REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_MSGSEQ_ADDR)));

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    SAL_SockAddrFree(clientAddr);
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC002
 * @precon DTLS 1.2 client and UDP listener with two FRAME receive slots.
 * @brief 1. Queue an invalid datagram in userInsertMsg followed by CH1 in recMsg.
 *        2. Queue two copies of CH1 with different record sequences, leaving the first HVR in the send slot.
 *        3. Queue valid CH2 before another initial ClientHello, then call Listen and Accept.
 * @expect 1. The invalid datagram is discarded and the next Listen processes CH1.
 *         2. The first HVR uses the first CH1 sequence; the listener processes both queued initial messages.
 *         3. Listen stops after accepting CH2; the following datagram remains in the receive slot. After
 *         removing that unrelated datagram, Accept and application data succeed.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC002(void)
{
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;
    DtlsHandshakeHeader clientHello = {0};
    uint8_t datagram[LISTEN_DGRAM_SIZE] = {0};
    uint8_t other[LISTEN_DGRAM_SIZE] = {0};
    uint8_t second[LISTEN_DGRAM_SIZE] = {0};
    uint8_t hvr[LISTEN_DGRAM_SIZE] = {0};
    uint8_t replyBuf[LISTEN_DGRAM_SIZE] = {0};
    uint32_t len = 0;
    uint32_t secondLen = 0;
    uint32_t hvrLen = 0;
    uint32_t replyLen = 0;

    FRAME_Init();
    ListenSetPeerV4(0xC0A80302u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    server = CreateListenServer(config);
    ASSERT_TRUE(server != NULL);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(client->io, datagram, sizeof(datagram), &len), HITLS_SUCCESS);
    ASSERT_TRUE(len != 0);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(datagram, len, &clientHello));

    memset(other, 0xFF, LISTEN_SMALL_MTU);
    memcpy(serverIo->userInsertMsg.msg, other, LISTEN_SMALL_MTU);
    serverIo->userInsertMsg.len = LISTEN_SMALL_MTU;
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, datagram, len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, hvr, sizeof(hvr), &hvrLen), HITLS_SUCCESS);
    ASSERT_EQ(hvrLen, 0);
    ASSERT_EQ(serverIo->recMsg.len, len);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, hvr, sizeof(hvr), &hvrLen), HITLS_SUCCESS);
    ASSERT_TRUE(CheckHandshakeHeader(hvr, hvrLen, HELLO_VERIFY_REQUEST, clientHello.recSeq, clientHello.msgSeq));
    ASSERT_EQ(serverIo->recMsg.len, 0);

    memcpy(other, datagram, len);
    BSL_Uint48ToByte(9, other + REC_DTLS_RECORD_EPOCH_OFFSET + sizeof(uint16_t));
    memcpy(serverIo->userInsertMsg.msg, datagram, len);
    serverIo->userInsertMsg.len = len;
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, other, len), HITLS_SUCCESS);
    int32_t ret = HITLS_Listen(server->ssl, clientAddr);
    ASSERT_TRUE(ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, replyBuf, sizeof(replyBuf), &replyLen), HITLS_SUCCESS);
    ASSERT_TRUE(CheckHandshakeHeader(replyBuf, replyLen, HELLO_VERIFY_REQUEST, clientHello.recSeq, clientHello.msgSeq));
    ASSERT_EQ(serverIo->recMsg.len, 0);
    ASSERT_EQ(serverIo->sndMsg.len, 0);

    ASSERT_EQ(FRAME_TransportRecMsg(client->io, hvr, hvrLen), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(client->io, second, sizeof(second), &secondLen), HITLS_SUCCESS);
    ASSERT_TRUE(secondLen != 0);
    memcpy(serverIo->userInsertMsg.msg, second, secondLen);
    serverIo->userInsertMsg.len = secondLen;
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, other, len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, replyBuf, sizeof(replyBuf), &replyLen), HITLS_SUCCESS);
    ASSERT_EQ(replyLen, 0);
    ASSERT_EQ(serverIo->recMsg.len, len);
    ASSERT_EQ(memcmp(serverIo->recMsg.msg, other, len), 0);

    /* The datagram that is left comes from another handshake: it is not given to this connection. */
    serverIo->recMsg.len = 0;
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(client, server), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    SAL_SockAddrFree(clientAddr);
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC003
 * @precon Three DTLS 1.2 listeners; two share one configuration and the third has its own.
 * @brief 1. Use the first listener to generate HVR for CH1.
 *        2. Copy the client's resulting CH2 to all three listeners.
 *        3. Call Listen on each and complete Accept on the first listener.
 * @expect 1. Both other contexts reject the original cookie and send HVR, although one shares the
 *         configuration.
 *         2. The generating context accepts the same cookie, completes the handshake and transfers application
 *         data.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC003(void)
{
    HITLS_Config *config = NULL;
    HITLS_Config *otherConfig = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *first = NULL;
    FRAME_LinkObj *second = NULL;
    FRAME_LinkObj *other = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;
    DtlsHandshakeHeader info = {0};

    FRAME_Init();
    ListenSetPeerV4(0xC0A80303u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    first = CreateListenServer(config);
    ASSERT_TRUE(first != NULL);
    FrameUioUserData *firstIo = BSL_UIO_GetUserData(first->io);
    second = CreateListenServer(config);
    ASSERT_TRUE(second != NULL);
    FrameUioUserData *secondIo = BSL_UIO_GetUserData(second->io);
    otherConfig = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(otherConfig != NULL);
    other = CreateListenServer(otherConfig);
    ASSERT_TRUE(other != NULL);
    FrameUioUserData *otherIo = BSL_UIO_GetUserData(other->io);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, first), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(firstIo->recMsg.msg, firstIo->recMsg.len, &info));
    ASSERT_EQ(HITLS_Listen(first->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(firstIo->sndMsg.msg, firstIo->sndMsg.len, &info));
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(first, client), HITLS_SUCCESS);
    ASSERT_EQ(info.hsType, HELLO_VERIFY_REQUEST);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, second), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(secondIo->recMsg.msg, secondIo->recMsg.len, &info));
    ASSERT_EQ(FRAME_TransportRecMsg(first->io, secondIo->recMsg.msg, secondIo->recMsg.len), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_TransportRecMsg(other->io, secondIo->recMsg.msg, secondIo->recMsg.len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(other->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(CheckHandshakeHeader(otherIo->sndMsg.msg, otherIo->sndMsg.len, HELLO_VERIFY_REQUEST,
        info.recSeq, info.msgSeq));
    ASSERT_EQ(HITLS_Listen(second->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(CheckHandshakeHeader(secondIo->sndMsg.msg, secondIo->sndMsg.len, HELLO_VERIFY_REQUEST,
        info.recSeq, info.msgSeq));
    ASSERT_EQ(HITLS_Listen(first->ssl, clientAddr), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, first, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(client, first), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    HITLS_CFG_FreeConfig(otherConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(first);
    FRAME_FreeLink(second);
    FRAME_FreeLink(other);
    SAL_SockAddrFree(clientAddr);
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC004
 * @precon DTLS 1.2 listener with a controllable simulated UDP peer address.
 * @brief 1. Obtain CH2 containing a cookie issued for the original IPv4 address and port.
 *        2. Replay the same CH2 with a changed IP, changed port and IPv6 address, one at a time.
 *        3. Restore the original peer and replay the unchanged CH2.
 * @expect 1. Each changed address receives HVR; the original address accepts the cookie.
 *         2. Listen returns the original peer address and Accept completes handshake and data transfer.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC004(void)
{
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;
    DtlsHandshakeHeader info = {0};
    uint8_t datagram[LISTEN_DGRAM_SIZE] = {0};
    uint8_t replyBuf[LISTEN_DGRAM_SIZE] = {0};
    uint32_t len = 0;
    uint32_t replyLen = 0;

    FRAME_Init();
    ListenSetPeerV4(0xC0A80304u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    server = CreateListenServer(config);
    ASSERT_TRUE(server != NULL);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->recMsg.msg, serverIo->recMsg.len, &info));
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->sndMsg.msg, serverIo->sndMsg.len, &info));
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(client->io, datagram, sizeof(datagram), &len), HITLS_SUCCESS);
    ASSERT_TRUE(len != 0);

    for (uint32_t i = 0; i < 3; i++) {
        if (i == 0) {
            ListenSetPeerV4(0xC0A80305u, LISTEN_CLIENT_PORT);
        } else if (i == 1) {
            ListenSetPeerV4(0xC0A80304u, LISTEN_CLIENT_PORT + 1);
        } else {
            ListenSetPeerV6(0x04, LISTEN_CLIENT_PORT);
        }
        ASSERT_EQ(FRAME_TransportRecMsg(server->io, datagram, len), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
        ASSERT_EQ(FRAME_TransportSendMsg(server->io, replyBuf, sizeof(replyBuf), &replyLen), HITLS_SUCCESS);
        ASSERT_TRUE(CheckHandshakeHeader(replyBuf, replyLen, HELLO_VERIFY_REQUEST,
            BSL_ByteToUint48(datagram + REC_DTLS_RECORD_EPOCH_OFFSET + sizeof(uint16_t)),
            BSL_ByteToUint16(datagram + REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_MSGSEQ_ADDR)));
    }

    ListenSetPeerV4(0xC0A80304u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, datagram, len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);
    ASSERT_EQ(serverIo->sndMsg.len, 0);
    ASSERT_TRUE(!server->ssl->isDtlsListen);
    ASSERT_TRUE(memcmp(clientAddr, &g_listenPeerAddr, g_listenPeerAddrLen) == 0);
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(client, server), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    SAL_SockAddrFree(clientAddr);
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC005
 * @precon DTLS 1.2 listener using the default usage-count-based cookie key rotation.
 * @brief 1. Generate HVR for CH1 and save the cookie-bearing CH2; verify that Listen accepts it.
 *        2. Replay CH1 COOKIE_SECRET_LIFETIME times to rotate the key once, then replay CH2 and finish Accept.
 *        3. Issue another COOKIE_SECRET_LIFETIME cookies and replay the original CH2.
 * @expect 1. The original cookie is accepted by the current key and remains valid under the previous key after
 *         one rotation.
 *         2. The handshake and application data succeed using the previous key.
 *         3. After replacing the previous key, the old cookie receives HVR.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC005(void)
{
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;
    uint8_t initial[LISTEN_DGRAM_SIZE] = {0};
    uint8_t datagram[LISTEN_DGRAM_SIZE] = {0};
    uint8_t reply[LISTEN_DGRAM_SIZE] = {0};
    uint32_t initialLen = 0;
    uint32_t len = 0;
    uint32_t replyLen = 0;

    FRAME_Init();
    ListenSetPeerV4(0xC0A80305u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);
    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    server = CreateListenServer(config);
    ASSERT_TRUE(server != NULL);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(client->io, initial, sizeof(initial), &initialLen), HITLS_SUCCESS);
    ASSERT_TRUE(initialLen != 0);
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, initial, initialLen), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, reply, sizeof(reply), &replyLen), HITLS_SUCCESS);
    ASSERT_TRUE(CheckHandshakeHeader(reply, replyLen, HELLO_VERIFY_REQUEST,
        BSL_ByteToUint48(initial + REC_DTLS_RECORD_EPOCH_OFFSET + sizeof(uint16_t)),
        BSL_ByteToUint16(initial + REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_MSGSEQ_ADDR)));
    ASSERT_EQ(FRAME_TransportRecMsg(client->io, reply, replyLen), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(client->io, datagram, sizeof(datagram), &len), HITLS_SUCCESS);
    ASSERT_TRUE(len != 0);
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, datagram, len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);
    ASSERT_EQ(serverIo->sndMsg.len, 0);
    ASSERT_TRUE(!server->ssl->isDtlsListen);

    for (uint32_t i = 0; i < COOKIE_SECRET_LIFETIME; i++) {
        ASSERT_EQ(FRAME_TransportRecMsg(server->io, initial, initialLen), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
        ASSERT_EQ(FRAME_TransportSendMsg(server->io, reply, sizeof(reply), &replyLen), HITLS_SUCCESS);
        ASSERT_TRUE(CheckHandshakeHeader(reply, replyLen, HELLO_VERIFY_REQUEST,
            BSL_ByteToUint48(initial + REC_DTLS_RECORD_EPOCH_OFFSET + sizeof(uint16_t)),
            BSL_ByteToUint16(initial + REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_MSGSEQ_ADDR)));
    }
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, datagram, len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);
    ASSERT_EQ(serverIo->sndMsg.len, 0);
    ASSERT_TRUE(!server->ssl->isDtlsListen);
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(client, server), HITLS_SUCCESS);

    for (uint32_t i = 0; i < COOKIE_SECRET_LIFETIME; i++) {
        ASSERT_EQ(FRAME_TransportRecMsg(server->io, initial, initialLen), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
        ASSERT_EQ(FRAME_TransportSendMsg(server->io, reply, sizeof(reply), &replyLen), HITLS_SUCCESS);
        ASSERT_TRUE(CheckHandshakeHeader(reply, replyLen, HELLO_VERIFY_REQUEST,
            BSL_ByteToUint48(initial + REC_DTLS_RECORD_EPOCH_OFFSET + sizeof(uint16_t)),
            BSL_ByteToUint16(initial + REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_MSGSEQ_ADDR)));
    }
    ASSERT_EQ(FRAME_TransportRecMsg(server->io, datagram, len), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, reply, sizeof(reply), &replyLen), HITLS_SUCCESS);
    ASSERT_TRUE(CheckHandshakeHeader(reply, replyLen, HELLO_VERIFY_REQUEST,
        BSL_ByteToUint48(datagram + REC_DTLS_RECORD_EPOCH_OFFSET + sizeof(uint16_t)),
        BSL_ByteToUint16(datagram + REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_MSGSEQ_ADDR)));

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    SAL_SockAddrFree(clientAddr);
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC006
 * @precon One DTLS 1.2 listener and five clients, with a simulated peer-address control callback.
 * @brief 1. Complete Cookie exchange for three clients while changing the peer address IPv4 -> IPv6 -> IPv4,
 *        reusing the output buffer.
 *        2. Complete Accept with the third client.
 *        3. Fail the peer-address control during cookie generation for the fourth client.
 *        4. Restore address lookup and complete Listen and Accept for the fifth client.
 * @expect 1. Listen outputs the current peer address for each exchange, including address family changes.
 *         2. Address lookup failure returns HITLS_MSG_HANDLE_COOKIE_ERR, consumes the CH and sends no HVR.
 *         3. Subsequent Listen, handshake and application data succeed.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC006(void)
{
    HITLS_Config *config = NULL;
    FRAME_LinkObj *clients[5] = {NULL, NULL, NULL, NULL, NULL};
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;

    FRAME_Init();
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    server = CreateListenServer(config);
    ASSERT_TRUE(server != NULL);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);
    for (uint32_t i = 0; i < sizeof(clients) / sizeof(clients[0]); i++) {
        clients[i] = FRAME_CreateLink(config, BSL_UIO_UDP);
        ASSERT_TRUE(clients[i] != NULL);
    }

    for (uint32_t i = 0; i < 3; i++) {
        if (i == 1) {
            ListenSetPeerV6(0x06, LISTEN_CLIENT_PORT);
        } else {
            ListenSetPeerV4(0xC0A80306u + i, LISTEN_CLIENT_PORT);
        }
        ASSERT_EQ(HITLS_Connect(clients[i]->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
        ASSERT_EQ(FRAME_TrasferMsgBetweenLink(clients[i], server), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
        ASSERT_TRUE(serverIo->sndMsg.len >= LISTEN_HS_HEADER_LEN);
        ASSERT_EQ(serverIo->sndMsg.msg[REC_DTLS_RECORD_HEADER_LEN], HELLO_VERIFY_REQUEST);
        ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, clients[i]), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Connect(clients[i]->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
        ASSERT_EQ(FRAME_TrasferMsgBetweenLink(clients[i], server), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);
        ASSERT_TRUE(memcmp(clientAddr, &g_listenPeerAddr, g_listenPeerAddrLen) == 0);
    }
    ASSERT_EQ(FRAME_CreateConnection(clients[2], server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(clients[2], server), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_Connect(clients[3]->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(clients[3], server), HITLS_SUCCESS);
    g_listenPeerAddrFail = true;
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_MSG_HANDLE_COOKIE_ERR);
    ASSERT_EQ(serverIo->sndMsg.len, 0);
    ASSERT_EQ(serverIo->recMsg.len, 0);
    ASSERT_TRUE(server->ssl->isDtlsListen == false);

    g_listenPeerAddrFail = false;
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(HITLS_Connect(clients[4]->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(clients[4], server), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(serverIo->sndMsg.len >= LISTEN_HS_HEADER_LEN);
    ASSERT_EQ(serverIo->sndMsg.msg[REC_DTLS_RECORD_HEADER_LEN], HELLO_VERIFY_REQUEST);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, clients[4]), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Connect(clients[4]->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(clients[4], server), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(clients[4], server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(clients[4], server), HITLS_SUCCESS);

EXIT:
    g_listenPeerAddrFail = false;
    HITLS_CFG_FreeConfig(config);
    for (uint32_t i = 0; i < sizeof(clients) / sizeof(clients[0]); i++) {
        FRAME_FreeLink(clients[i]);
    }
    FRAME_FreeLink(server);
    SAL_SockAddrFree(clientAddr);
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC007
 * @precon DTLS 1.2 UDP listener with flight transmission enabled.
 * @brief 1. Send CH1; for the busy vector, replace the write callback with one returning zero written bytes.
 *        2. In the busy vector, restore the write callback, change the peer address and replay CH1.
 *        3. Deliver the emitted HVR to the client and send CH2, then complete Accept.
 * @expect 1. Normal HVR is available after Listen; the busy path returns IO_BUSY and sends no datagram.
 *         2. The next Listen sends HVR with the CH1 sequence numbers for the new peer.
 *         3. CH2 is accepted and handshake and application data succeed.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC007(int busy)
{
#ifndef HITLS_TLS_FEATURE_FLIGHT
    (void)busy;
    SKIP_TEST();
#else
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;
    DtlsHandshakeHeader clientHello = {0};
    DtlsHandshakeHeader reply = {0};

    FRAME_Init();
    ListenSetPeerV4(0xC0A80307u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    server = CreateListenServer(config);
    ASSERT_TRUE(server != NULL);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);
    ASSERT_EQ(HITLS_SetFlightTransmitSwitch(server->ssl, true), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->recMsg.msg, serverIo->recMsg.len, &clientHello));
    if (busy) {
        uint8_t datagram[LISTEN_DGRAM_SIZE];
        uint32_t len = serverIo->recMsg.len;
        ASSERT_TRUE(len <= sizeof(datagram));
        memcpy(datagram, serverIo->recMsg.msg, len);
        server->io->method.uioWrite = ListenBusyWrite;
        ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_IO_BUSY);
        ASSERT_EQ(serverIo->sndMsg.len, 0);
        server->io->method.uioWrite = FRAME_Write;
        ListenSetPeerV4(0xC0A80308u, LISTEN_CLIENT_PORT);
        ASSERT_EQ(FRAME_TransportRecMsg(server->io, datagram, len), HITLS_SUCCESS);
    }
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->sndMsg.msg, serverIo->sndMsg.len, &reply));
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    ASSERT_EQ(reply.hsType, HELLO_VERIFY_REQUEST);
    ASSERT_TRUE(reply.recSeq == clientHello.recSeq);
    ASSERT_EQ(reply.msgSeq, clientHello.msgSeq);

    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->recMsg.msg, serverIo->recMsg.len, &clientHello));
    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);
#ifdef HITLS_TLS_FEATURE_ANTI_REPLAY
    ASSERT_TRUE(RecAntiReplayCheck(&server->ssl->recCtx->readStates.currentState->window, clientHello.recSeq));
#endif
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(client, server), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    SAL_SockAddrFree(clientAddr);
#endif
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC008
 * @precon One DTLS 1.2 UDP server and three clients; ordinary Accept cookie exchange uses the default disabled
 *        setting.
 * @brief 1. Perform the full Listen cookie exchange and Accept handshake for two clients successively on the
 *        same server context.
 *        2. Call Listen with an empty receive buffer to reset the context.
 *        3. Send the third client's initial ClientHello directly to Accept.
 * @expect 1. Both Listen/Accept exchanges complete and transfer application data.
 *         2. Direct Accept sends ServerHello without HVR and completes handshake and application data transfer.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_LISTEN_COMMON_FUNC_TC008(void)
{
    HITLS_Config *config = NULL;
    FRAME_LinkObj *clients[3] = {NULL, NULL, NULL};
    FRAME_LinkObj *server = NULL;
    BSL_SAL_SockAddr clientAddr = NULL;
    DtlsHandshakeHeader info = {0};

    FRAME_Init();
    ListenSetPeerV4(0xC0A80308u, LISTEN_CLIENT_PORT);
    ASSERT_EQ(SAL_SockAddrNew(&clientAddr), BSL_SUCCESS);

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    server = CreateListenServer(config);
    ASSERT_TRUE(server != NULL);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);
    for (uint32_t i = 0; i < sizeof(clients) / sizeof(clients[0]); i++) {
        clients[i] = FRAME_CreateLink(config, BSL_UIO_UDP);
        ASSERT_TRUE(clients[i] != NULL);
    }

    for (uint32_t i = 0; i < 2; i++) {
        ASSERT_EQ(HITLS_Connect(clients[i]->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
        ASSERT_EQ(FRAME_TrasferMsgBetweenLink(clients[i], server), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
        ASSERT_TRUE(serverIo->sndMsg.len >= LISTEN_HS_HEADER_LEN);
        ASSERT_EQ(serverIo->sndMsg.msg[REC_DTLS_RECORD_HEADER_LEN], HELLO_VERIFY_REQUEST);
        ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, clients[i]), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Connect(clients[i]->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
        ASSERT_EQ(FRAME_TrasferMsgBetweenLink(clients[i], server), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_SUCCESS);
        ASSERT_EQ(FRAME_CreateConnection(clients[i], server, true, HS_STATE_BUTT), HITLS_SUCCESS);
        ASSERT_EQ(CheckApplicationData(clients[i], server), HITLS_SUCCESS);
    }

    ASSERT_EQ(HITLS_Listen(server->ssl, clientAddr), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(HITLS_Connect(clients[2]->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(clients[2], server), HITLS_SUCCESS);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->recMsg.msg, serverIo->recMsg.len, &info));
    int32_t ret = HITLS_Accept(server->ssl);
    ASSERT_TRUE(ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY);
    ASSERT_TRUE(ParseDtlsHandshakeHeader(serverIo->sndMsg.msg, serverIo->sndMsg.len, &info));
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, clients[2]), HITLS_SUCCESS);
    ASSERT_EQ(info.hsType, SERVER_HELLO);
    ASSERT_EQ(FRAME_CreateConnection(clients[2], server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(CheckApplicationData(clients[2], server), HITLS_SUCCESS);

EXIT:
    HITLS_CFG_FreeConfig(config);
    for (uint32_t i = 0; i < sizeof(clients) / sizeof(clients[0]); i++) {
        FRAME_FreeLink(clients[i]);
    }
    FRAME_FreeLink(server);
    SAL_SockAddrFree(clientAddr);
}
/* END_CASE */
