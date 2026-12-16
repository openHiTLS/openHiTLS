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
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include "helper.h"
#include "hs_msg.h"
#include "hs_msg_dump.h"
#include "bsl_err.h"
#include "bsl_err_internal.h"
#include "bsl_errno.h"
#include "bsl_module_list.h"
#include "hitls.h"
#include "hitls_config.h"
#include "hitls_debug.h"
#include "hitls_error.h"
#include "frame_tls.h"
#include "frame_link.h"
#include "rec.h"

/* END_HEADER */

#ifdef HITLS_TLS_MSG_DUMP
#define DUMP_CAPTURE_BUF_SIZE 8192

static void AppendKeyShareEntry(KeyShare *head, KeyShare *entry, uint16_t group, uint16_t keySize)
{
    entry->group = group;
    entry->keyExchangeSize = keySize;
    entry->keyExchange = NULL;
    BSL_LIST_INIT(&entry->head);
    LIST_ADD_BEFORE(&head->head, &entry->head);
}

static void RestoreFd(int savedFd, int targetFd)
{
    ASSERT_TRUE(savedFd >= 0);
    ASSERT_TRUE(dup2(savedFd, targetFd) >= 0);
    ASSERT_TRUE(close(savedFd) == 0);
EXIT:
    return;
}

static void CaptureDumpOutput(const HS_Msg *msg, char *outBuf, size_t outBufSize)
{
    int savedStderr = -1;
    int pipeFd[2] = {-1, -1};
    ssize_t readLen = 0;

    ASSERT_TRUE(outBuf != NULL);
    ASSERT_TRUE(outBufSize > 0);
    outBuf[0] = '\0';

    ASSERT_TRUE(pipe(pipeFd) == 0);
    savedStderr = dup(STDERR_FILENO);
    ASSERT_TRUE(savedStderr >= 0);
    ASSERT_TRUE(dup2(pipeFd[1], STDERR_FILENO) >= 0);
    ASSERT_TRUE(close(pipeFd[1]) == 0);
    pipeFd[1] = -1;

    HS_DumpRecvMsg(msg);
    ASSERT_TRUE(fflush(stderr) == 0);
    RestoreFd(savedStderr, STDERR_FILENO);
    savedStderr = -1;

    readLen = read(pipeFd[0], outBuf, outBufSize - 1);
    ASSERT_TRUE(readLen >= 0);
    outBuf[readLen] = '\0';

EXIT:
    if (savedStderr >= 0) {
        RestoreFd(savedStderr, STDERR_FILENO);
    }
    if (pipeFd[0] >= 0) {
        (void)close(pipeFd[0]);
    }
    if (pipeFd[1] >= 0) {
        (void)close(pipeFd[1]);
    }
}
#endif /* HITLS_TLS_MSG_DUMP */

/**
 * @test UT_TLS_HS_MSG_DUMP_CLIENTHELLO_EXTENSIONS_TC001
 * @precon HITLS_TLS_MSG_DUMP is enabled.
 * @brief Capture the formatted ClientHello with known and GREASE values, key shares and ALPN.
 * @expect The dump identifies the algorithms, GREASE values, key sizes and application protocols.
 */
/* BEGIN_CASE */
void UT_TLS_HS_MSG_DUMP_CLIENTHELLO_EXTENSIONS_TC001(void)
{
#ifndef HITLS_TLS_MSG_DUMP
    SKIP_TEST();
#else
    HS_Msg msg = {0};
    KeyShare keyShareHead = {0};
    KeyShare keyShare1 = {0};
    KeyShare keyShare2 = {0};
    uint16_t supportedVersions[] = {0x0304, 0x2a2a};
    uint16_t supportedGroups[] = {0x001d, 0x2a2a};
    uint16_t signatureAlgorithms[] = {0x0804, 0x0a0a};
    uint16_t cipherSuites[] = {0x1301, 0x0a0a};
    uint8_t serverName[] = "test\nsite";
    uint8_t alpnList[] = {0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    char dumpBuf[DUMP_CAPTURE_BUF_SIZE] = {0};

    msg.type = CLIENT_HELLO;
    msg.length = 0;
    msg.body.clientHello.version = 0x0303;
    msg.body.clientHello.cipherSuites = cipherSuites;
    msg.body.clientHello.cipherSuitesSize = sizeof(cipherSuites) / sizeof(cipherSuites[0]);
    msg.body.clientHello.extension.flag.haveSupportedVers = true;
    msg.body.clientHello.extension.flag.haveSupportedGroups = true;
    msg.body.clientHello.extension.flag.haveSignatureAlgorithms = true;
    msg.body.clientHello.extension.flag.haveKeyShare = true;
    msg.body.clientHello.extension.flag.haveServerName = true;
    msg.body.clientHello.extension.flag.haveAlpn = true;
    msg.body.clientHello.extension.content.serverName = serverName;
    msg.body.clientHello.extension.content.serverNameSize = sizeof(serverName);
    msg.body.clientHello.extension.content.supportedVersions = supportedVersions;
    msg.body.clientHello.extension.content.supportedVersionsCount =
        sizeof(supportedVersions) / sizeof(supportedVersions[0]);
    msg.body.clientHello.extension.content.supportedGroups = supportedGroups;
    msg.body.clientHello.extension.content.supportedGroupsSize =
        sizeof(supportedGroups) / sizeof(supportedGroups[0]);
    msg.body.clientHello.extension.content.signatureAlgorithms = signatureAlgorithms;
    msg.body.clientHello.extension.content.signatureAlgorithmsSize =
        sizeof(signatureAlgorithms) / sizeof(signatureAlgorithms[0]);
    msg.body.clientHello.extension.content.alpnList = alpnList;
    msg.body.clientHello.extension.content.alpnListSize = sizeof(alpnList);
    msg.body.clientHello.extension.content.keyShare = &keyShareHead;

    BSL_LIST_INIT(&keyShareHead.head);
    AppendKeyShareEntry(&keyShareHead, &keyShare1, 0x001d, 32);
    AppendKeyShareEntry(&keyShareHead, &keyShare2, 0x2a2a, 64);

    CaptureDumpOutput(&msg, dumpBuf, sizeof(dumpBuf));

#ifdef HITLS_TLS_SUITE_AES_128_GCM_SHA256
    ASSERT_TRUE(strstr(dumpBuf, "0x1301(TLS_AES_128_GCM_SHA256)") != NULL);
#else
    ASSERT_TRUE(strstr(dumpBuf, "0x1301(unknown)") != NULL);
#endif
    ASSERT_TRUE(strstr(dumpBuf, "0x2a2a(GREASE)") != NULL);
    ASSERT_TRUE(strstr(dumpBuf, "0x001d(x25519)") != NULL);
    ASSERT_TRUE(strstr(dumpBuf, "0x0804(rsa_pss_rsae_sha256)") != NULL);
    ASSERT_TRUE(strstr(dumpBuf, "group=0x001d(x25519), key_size=32") != NULL);
    ASSERT_TRUE(strstr(dumpBuf, "group=0x2a2a(GREASE), key_size=64") != NULL);
    ASSERT_TRUE(strstr(dumpBuf, "server_name (9): test\\x0asite\n") != NULL);
    ASSERT_TRUE(strstr(dumpBuf, "alpn (12 bytes): h2, http/1.1") != NULL);

EXIT:
    return;
#endif /* HITLS_TLS_MSG_DUMP */
}
/* END_CASE */

#ifdef HITLS_TLS_MSG_DUMP
static size_t ReadAllFromStream(FILE *fp, char *buf, size_t cap)
{
    if (fp == NULL || buf == NULL || cap == 0) {
        return 0;
    }
    (void)fflush(fp);
    (void)fseek(fp, 0, SEEK_SET);
    size_t n = fread(buf, 1, cap - 1u, fp);
    buf[n] = '\0';
    (void)fseek(fp, 0, SEEK_END);
    return n;
}

#if defined(HITLS_TLS_PROTO_TLS13) && defined(HITLS_TLS_HOST_CLIENT) && \
    defined(HITLS_TLS_HOST_SERVER) && defined(HITLS_TLS_FEATURE_INDICATOR)
typedef struct {
    uint32_t sendHsCount;
    uint32_t recvHsCount;
} DumpTestBusinessState;

static void DumpTestBusinessMsgCb(int32_t writePoint, int32_t tlsVersion, int32_t contentType,
    const void *msg, uint32_t msgLen, HITLS_Ctx *ctx, void *arg)
{
    (void)tlsVersion;
    (void)msg;
    (void)msgLen;
    (void)ctx;
    DumpTestBusinessState *st = (DumpTestBusinessState *)arg;
    if (st == NULL || contentType != REC_TYPE_HANDSHAKE) {
        return;
    }
    if (writePoint != 0) {
        st->sendHsCount++;
    } else {
        st->recvHsCount++;
    }
}

static ssize_t DrainNonBlockingPipe(int fd, char *buf, size_t cap)
{
    (void)fflush(stderr);
    ssize_t total = 0;
    while ((size_t)total + 1u < cap) {
        ssize_t n = read(fd, buf + total, cap - 1u - (size_t)total);
        if (n > 0) {
            total += n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    buf[total] = '\0';
    return total;
}

#ifdef HITLS_TLS_CONNECTION_INFO_NEGOTIATION
static bool FormatHsRandomPrefix(HITLS_Ctx *ctx, bool isClient, char *out, size_t outCap)
{
    uint8_t rnd[32] = {0};
    uint32_t rndLen = sizeof(rnd);
    if (HITLS_GetHsRandom(ctx, rnd, &rndLen, isClient) != HITLS_SUCCESS || rndLen < 16u || outCap < 49u) {
        return false;
    }
    size_t off = 0;
    for (uint32_t i = 0; i < 16u; i++) {
        int n = snprintf(out + off, outCap - off, "%02x ", rnd[i]);
        if (n < 0 || (size_t)n >= outCap - off) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static void NormalizeDumpWhitespace(const char *src, char *dst, size_t dstCap)
{
    if (src == NULL || dst == NULL || dstCap == 0u) {
        return;
    }
    size_t outIdx = 0u;
    bool inSpace = false;
    for (size_t i = 0u; src[i] != '\0' && outIdx + 1u < dstCap; i++) {
        char c = src[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            if (!inSpace) {
                dst[outIdx++] = ' ';
                inSpace = true;
            }
        } else {
            dst[outIdx++] = c;
            inSpace = false;
        }
    }
    dst[outIdx] = '\0';
}
#endif

static bool StepInterleavedPair(FRAME_LinkObj *client, FRAME_LinkObj *server, bool *cDone, bool *sDone)
{
    if (!(*cDone)) {
        int32_t r = HITLS_Connect(client->ssl);
        if (r == HITLS_SUCCESS) {
            *cDone = true;
        } else if (r != HITLS_REC_NORMAL_RECV_BUF_EMPTY && r != HITLS_REC_NORMAL_IO_BUSY) {
            return false;
        }
        if (FRAME_TrasferMsgBetweenLink(client, server) != HITLS_SUCCESS) {
            return false;
        }
    }
    if (!(*sDone)) {
        int32_t r = HITLS_Accept(server->ssl);
        if (r == HITLS_SUCCESS) {
            *sDone = true;
        } else if (r != HITLS_REC_NORMAL_RECV_BUF_EMPTY && r != HITLS_REC_NORMAL_IO_BUSY) {
            return false;
        }
        if (FRAME_TrasferMsgBetweenLink(server, client) != HITLS_SUCCESS) {
            return false;
        }
    }
    return true;
}
#endif /* TLS13 && CLIENT && SERVER && INDICATOR */
#endif /* HITLS_TLS_MSG_DUMP */

/**
 * @test   SDV_TLS_HS_MSG_DUMP_PER_CONN_TC001
 * @spec   PR 1994 C21 / T4.4
 * @title  Verify per-connection HITLS_HsMsgDumpCb isolation during overlapping handshakes, default silence, and revocation.
 * @precon HITLS_TLS_MSG_DUMP and HITLS_TLS_PROTO_TLS13 enabled.
 * @brief  1. Redirect stderr and run Connection A with no msgCb.
 *         2. Interleave Connections B (ordinary business msgCb), C (client dump -> streamC),
 *            D (server dump -> streamD), and E (silent) step-by-step concurrently in the same process.
 *         3. Revoke HITLS_HsMsgDumpCb on Connection C client, bind streamServerC on server, and run TLS 1.3 KeyUpdate.
 * @expect 1. Connection A produces zero stderr output.
 *         2. Interleaved B/C/D/E handshakes run concurrently with business msgCb active on B,
 *            isolating dumps strictly to each connection's stream (verified by unique handshake randoms)
 *            with zero leakage to stderr or across streams.
 *         3. After HITLS_SetMsgCb(ctx, NULL), KeyUpdate flows (observed on server) while revoked client emits nothing.
 */
/* BEGIN_CASE */
void SDV_TLS_HS_MSG_DUMP_PER_CONN_TC001(void)
{
#if !defined(HITLS_TLS_MSG_DUMP) || !defined(HITLS_TLS_PROTO_TLS13) || \
    !defined(HITLS_TLS_HOST_CLIENT) || !defined(HITLS_TLS_HOST_SERVER) || \
    !defined(HITLS_TLS_FEATURE_INDICATOR)
    SKIP_TEST();
#else
    FRAME_Init();
    HITLS_Config *cCfg = NULL;
    HITLS_Config *sCfg = NULL;
    FRAME_LinkObj *clientA = NULL, *serverA = NULL;
    FRAME_LinkObj *clientB = NULL, *serverB = NULL;
    FRAME_LinkObj *clientC = NULL, *serverC = NULL;
    FRAME_LinkObj *clientD = NULL, *serverD = NULL;
    FRAME_LinkObj *clientE = NULL, *serverE = NULL;
    FILE *streamC = NULL;
    FILE *streamD = NULL;
    FILE *streamServerC = NULL;
    int savedStderr = -1;
    int pipeFd[2] = {-1, -1};
    char *buf = NULL;
#ifdef HITLS_TLS_CONNECTION_INFO_NEGOTIATION
    char *normBuf = NULL;
#endif
    const size_t bufCap = 65536u;

    buf = (char *)malloc(bufCap);
    ASSERT_TRUE(buf != NULL);
#ifdef HITLS_TLS_CONNECTION_INFO_NEGOTIATION
    normBuf = (char *)malloc(bufCap);
    ASSERT_TRUE(normBuf != NULL);
#endif

    ASSERT_TRUE(pipe(pipeFd) == 0);
    int flags = fcntl(pipeFd[0], F_GETFL, 0);
    ASSERT_TRUE(flags >= 0 && fcntl(pipeFd[0], F_SETFL, flags | O_NONBLOCK) == 0);
    savedStderr = dup(STDERR_FILENO);
    ASSERT_TRUE(savedStderr >= 0);
    ASSERT_TRUE(dup2(pipeFd[1], STDERR_FILENO) >= 0);

    cCfg = HITLS_CFG_NewTLS13Config();
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(cCfg != NULL && sCfg != NULL);
#ifdef HITLS_TLS_FEATURE_SESSION_TICKET
    ASSERT_EQ(HITLS_CFG_SetTicketNums(sCfg, 0), HITLS_SUCCESS);
#endif

    /* 1. Connection A: no msgCb -> stderr must stay completely silent */
    clientA = FRAME_CreateLink(cCfg, BSL_UIO_TCP);
    serverA = FRAME_CreateLink(sCfg, BSL_UIO_TCP);
    ASSERT_TRUE(clientA != NULL && serverA != NULL);
    ASSERT_EQ(FRAME_CreateConnection(clientA, serverA, false, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(DrainNonBlockingPipe(pipeFd[0], buf, bufCap), 0);

    /* 2. Interleaved overlapping handshakes:
     *    B (ordinary business msgCb), C (client dump -> streamC), D (server dump -> streamD), E (silent). */
    DumpTestBusinessState bizClient = {0};
    DumpTestBusinessState bizServer = {0};
    streamC = tmpfile();
    streamD = tmpfile();
    streamServerC = tmpfile();
    ASSERT_TRUE(streamC != NULL && streamD != NULL && streamServerC != NULL);

    clientB = FRAME_CreateLink(cCfg, BSL_UIO_TCP);
    serverB = FRAME_CreateLink(sCfg, BSL_UIO_TCP);
    clientC = FRAME_CreateLink(cCfg, BSL_UIO_TCP);
    serverC = FRAME_CreateLink(sCfg, BSL_UIO_TCP);
    clientD = FRAME_CreateLink(cCfg, BSL_UIO_TCP);
    serverD = FRAME_CreateLink(sCfg, BSL_UIO_TCP);
    clientE = FRAME_CreateLink(cCfg, BSL_UIO_TCP);
    serverE = FRAME_CreateLink(sCfg, BSL_UIO_TCP);
    ASSERT_TRUE(clientB != NULL && serverB != NULL &&
                clientC != NULL && serverC != NULL &&
                clientD != NULL && serverD != NULL &&
                clientE != NULL && serverE != NULL);

    ASSERT_EQ(HITLS_SetMsgCb(clientB->ssl, DumpTestBusinessMsgCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMsgCbArg(clientB->ssl, &bizClient), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMsgCb(serverB->ssl, DumpTestBusinessMsgCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMsgCbArg(serverB->ssl, &bizServer), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMsgCb(clientC->ssl, HITLS_HsMsgDumpCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMsgCbArg(clientC->ssl, streamC), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMsgCb(serverD->ssl, HITLS_HsMsgDumpCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMsgCbArg(serverD->ssl, streamD), HITLS_SUCCESS);

    bool bDone = false, sBDone = false;
    bool cDone = false, sCDone = false;
    bool dDone = false, sDDone = false;
    bool eDone = false, sEDone = false;
    bool observedOverlap = false;
    for (uint32_t step = 0; step < 64u &&
         (!bDone || !sBDone || !cDone || !sCDone || !dDone || !sDDone || !eDone || !sEDone); step++) {
        ASSERT_TRUE(StepInterleavedPair(clientB, serverB, &bDone, &sBDone));
        ASSERT_TRUE(StepInterleavedPair(clientC, serverC, &cDone, &sCDone));
        ASSERT_TRUE(StepInterleavedPair(clientD, serverD, &dDone, &sDDone));
        ASSERT_TRUE(StepInterleavedPair(clientE, serverE, &eDone, &sEDone));
        if (!bDone && !cDone && !dDone && !eDone &&
            bizClient.sendHsCount > 0u && bizServer.recvHsCount > 0u &&
            ReadAllFromStream(streamC, buf, bufCap) > 0u &&
            ReadAllFromStream(streamD, buf, bufCap) > 0u) {
            observedOverlap = true;
        }
    }
    ASSERT_TRUE(bDone && sBDone && cDone && sCDone && dDone && sDDone && eDone && sEDone);
    ASSERT_TRUE(observedOverlap);
    ASSERT_TRUE(bizClient.sendHsCount > 0u && bizClient.recvHsCount > 0u);
    ASSERT_TRUE(bizServer.sendHsCount > 0u && bizServer.recvHsCount > 0u);
    ASSERT_EQ(DrainNonBlockingPipe(pipeFd[0], buf, bufCap), 0);

    size_t lenC = ReadAllFromStream(streamC, buf, bufCap);
    ASSERT_TRUE(lenC > 0);
    ASSERT_TRUE(strstr(buf, "[SEND] ClientHello") != NULL);
    ASSERT_TRUE(strstr(buf, "[RECV] ServerHello") != NULL);
    ASSERT_TRUE(strstr(buf, "[RECV] EncryptedExtensions") != NULL);
    ASSERT_TRUE(strstr(buf, "[RECV] Certificate (") != NULL);
    ASSERT_TRUE(strstr(buf, "[RECV] CertificateVerify (") != NULL);
    ASSERT_TRUE(strstr(buf, "[RECV] Finished") != NULL);
    ASSERT_TRUE(strstr(buf, "[SEND] Finished") != NULL);
#ifdef HITLS_TLS_CONNECTION_INFO_NEGOTIATION
    char srvRndB[64] = {0}, srvRndC[64] = {0}, srvRndD[64] = {0}, srvRndE[64] = {0};
    char cliRndB[64] = {0}, cliRndC[64] = {0}, cliRndD[64] = {0}, cliRndE[64] = {0};
    ASSERT_TRUE(FormatHsRandomPrefix(clientB->ssl, false, srvRndB, sizeof(srvRndB)));
    ASSERT_TRUE(FormatHsRandomPrefix(clientC->ssl, false, srvRndC, sizeof(srvRndC)));
    ASSERT_TRUE(FormatHsRandomPrefix(clientD->ssl, false, srvRndD, sizeof(srvRndD)));
    ASSERT_TRUE(FormatHsRandomPrefix(clientE->ssl, false, srvRndE, sizeof(srvRndE)));
    ASSERT_TRUE(FormatHsRandomPrefix(serverB->ssl, true, cliRndB, sizeof(cliRndB)));
    ASSERT_TRUE(FormatHsRandomPrefix(serverC->ssl, true, cliRndC, sizeof(cliRndC)));
    ASSERT_TRUE(FormatHsRandomPrefix(serverD->ssl, true, cliRndD, sizeof(cliRndD)));
    ASSERT_TRUE(FormatHsRandomPrefix(serverE->ssl, true, cliRndE, sizeof(cliRndE)));
    NormalizeDumpWhitespace(buf, normBuf, bufCap);
    ASSERT_TRUE(strstr(normBuf, cliRndC) != NULL);
    ASSERT_TRUE(strstr(normBuf, srvRndC) != NULL);
    ASSERT_TRUE(strstr(normBuf, cliRndB) == NULL);
    ASSERT_TRUE(strstr(normBuf, srvRndB) == NULL);
    ASSERT_TRUE(strstr(normBuf, cliRndD) == NULL);
    ASSERT_TRUE(strstr(normBuf, srvRndD) == NULL);
    ASSERT_TRUE(strstr(normBuf, cliRndE) == NULL);
    ASSERT_TRUE(strstr(normBuf, srvRndE) == NULL);
#endif

    size_t lenD = ReadAllFromStream(streamD, buf, bufCap);
    ASSERT_TRUE(lenD > 0);
    ASSERT_TRUE(strstr(buf, "[RECV] ClientHello") != NULL);
    ASSERT_TRUE(strstr(buf, "[SEND] ServerHello") != NULL);
    ASSERT_TRUE(strstr(buf, "[SEND] EncryptedExtensions") != NULL);
    ASSERT_TRUE(strstr(buf, "[SEND] Certificate (") != NULL);
    ASSERT_TRUE(strstr(buf, "[SEND] CertificateVerify (") != NULL);
    ASSERT_TRUE(strstr(buf, "[SEND] Finished") != NULL);
    ASSERT_TRUE(strstr(buf, "[RECV] Finished") != NULL);
#ifdef HITLS_TLS_CONNECTION_INFO_NEGOTIATION
    NormalizeDumpWhitespace(buf, normBuf, bufCap);
    ASSERT_TRUE(strstr(normBuf, cliRndD) != NULL);
    ASSERT_TRUE(strstr(normBuf, srvRndD) != NULL);
    ASSERT_TRUE(strstr(normBuf, cliRndB) == NULL);
    ASSERT_TRUE(strstr(normBuf, srvRndB) == NULL);
    ASSERT_TRUE(strstr(normBuf, cliRndC) == NULL);
    ASSERT_TRUE(strstr(normBuf, srvRndC) == NULL);
    ASSERT_TRUE(strstr(normBuf, cliRndE) == NULL);
    ASSERT_TRUE(strstr(normBuf, srvRndE) == NULL);
#endif

    /* 3. Revoke callback on clientC, attach streamServerC on serverC, then trigger TLS 1.3 KeyUpdate */
    ASSERT_EQ(HITLS_SetMsgCb(clientC->ssl, NULL), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMsgCbArg(clientC->ssl, NULL), HITLS_SUCCESS);
#ifdef HITLS_TLS_FEATURE_KEY_UPDATE
    ASSERT_EQ(HITLS_SetMsgCb(serverC->ssl, HITLS_HsMsgDumpCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMsgCbArg(serverC->ssl, streamServerC), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_KeyUpdate(clientC->ssl, HITLS_UPDATE_REQUESTED), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Connect(clientC->ssl), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(clientC, serverC), HITLS_SUCCESS);
    uint8_t readTmp[64] = {0};
    uint32_t readTmpLen = 0;
    ASSERT_EQ(HITLS_Read(serverC->ssl, readTmp, sizeof(readTmp), &readTmpLen), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(serverC, clientC), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Read(clientC->ssl, readTmp, sizeof(readTmp), &readTmpLen), HITLS_REC_NORMAL_RECV_BUF_EMPTY);

    /* Server observed the KeyUpdate exchange, while revoked clientC, streamD, and stderr emitted nothing */
    size_t lenSrvC = ReadAllFromStream(streamServerC, buf, bufCap);
    ASSERT_TRUE(lenSrvC > 0);
    ASSERT_TRUE(strstr(buf, "[RECV] KeyUpdate") != NULL);
    ASSERT_TRUE(strstr(buf, "[SEND] KeyUpdate") != NULL);
    ASSERT_EQ(ReadAllFromStream(streamC, buf, bufCap), lenC);
    ASSERT_EQ(ReadAllFromStream(streamD, buf, bufCap), lenD);
    ASSERT_EQ(DrainNonBlockingPipe(pipeFd[0], buf, bufCap), 0);
#endif

EXIT:
    if (savedStderr >= 0) {
        RestoreFd(savedStderr, STDERR_FILENO);
    }
    if (pipeFd[0] >= 0) {
        (void)close(pipeFd[0]);
    }
    if (pipeFd[1] >= 0) {
        (void)close(pipeFd[1]);
    }
    if (streamServerC != NULL) {
        (void)fclose(streamServerC);
    }
    if (streamD != NULL) {
        (void)fclose(streamD);
    }
    if (streamC != NULL) {
        (void)fclose(streamC);
    }
    FRAME_FreeLink(clientE);
    FRAME_FreeLink(serverE);
    FRAME_FreeLink(clientD);
    FRAME_FreeLink(serverD);
    FRAME_FreeLink(clientC);
    FRAME_FreeLink(serverC);
    FRAME_FreeLink(clientB);
    FRAME_FreeLink(serverB);
    FRAME_FreeLink(clientA);
    FRAME_FreeLink(serverA);
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(sCfg);
#ifdef HITLS_TLS_CONNECTION_INFO_NEGOTIATION
    free(normBuf);
#endif
    free(buf);
#endif
}
/* END_CASE */

/**
 * @test   UT_TLS_HS_MSG_DUMP_RAW_CB_TC001
 * @spec   PR 1994 C21 / T4.4
 * @title  Verify HITLS_HsMsgDumpCb edge cases: NULL arg->stderr, non-handshake ignore, truncation safety, DTLS header.
 * @precon HITLS_TLS_MSG_DUMP enabled.
 * @brief  1. Invoke HITLS_HsMsgDumpCb with arg == NULL and confirm stderr receives formatted output.
 *         2. Invoke with non-handshake content types and confirm no output.
 *         3. Invoke with NULL/empty/truncated handshake records and confirm safe handling.
 *         4. Invoke with a DTLS 1.2 12-byte handshake header and a TLS 1.3 ClientHello with trust_anchors extension.
 * @expect All edge cases format cleanly or ignore without out-of-bounds reads or crashes.
 */
/* BEGIN_CASE */
void UT_TLS_HS_MSG_DUMP_RAW_CB_TC001(void)
{
#ifndef HITLS_TLS_MSG_DUMP
    SKIP_TEST();
#else
    FILE *fp = NULL;
    int savedStderr = -1;
    int pipeFd[2] = {-1, -1};
    char buf[DUMP_CAPTURE_BUF_SIZE] = {0};

    fp = tmpfile();
    ASSERT_TRUE(fp != NULL);

    /* Non-handshake contentType and NULL/empty inputs must produce zero output */
    static const uint8_t alertPayload[] = {0x02, 0x28};
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLS13, REC_TYPE_ALERT, alertPayload, sizeof(alertPayload), NULL, fp);
    HITLS_HsMsgDumpCb(1, HITLS_VERSION_TLS13, REC_TYPE_APP, alertPayload, sizeof(alertPayload), NULL, fp);
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, NULL, 10, NULL, fp);
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, alertPayload, 0, NULL, fp);
    ASSERT_EQ(ReadAllFromStream(fp, buf, sizeof(buf)), 0u);

    /* Truncated handshake frames must not crash or read out of bounds */
    static const uint8_t trunc1[] = {0x01};
    static const uint8_t trunc3[] = {0x01, 0x00, 0x00};
    static const uint8_t truncCh[] = {0x01, 0x00, 0x00, 0x04, 0x03, 0x03, 0xaa, 0xbb};
    static const uint8_t truncSh[] = {0x02, 0x00, 0x00, 0x02, 0x03, 0x03};
    static const uint8_t truncCert[] = {0x0b, 0x00, 0x00, 0x02, 0x00, 0x01};
    static const uint8_t truncCv[] = {0x0f, 0x00, 0x00, 0x02, 0x08, 0x04};
    static const uint8_t truncKu[] = {0x18, 0x00, 0x00, 0x00};
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, trunc1, sizeof(trunc1), NULL, fp);
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, trunc3, sizeof(trunc3), NULL, fp);
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, truncCh, sizeof(truncCh), NULL, fp);
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, truncSh, sizeof(truncSh), NULL, fp);
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, truncCert, sizeof(truncCert), NULL, fp);
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, truncCv, sizeof(truncCv), NULL, fp);
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, truncKu, sizeof(truncKu), NULL, fp);
    ASSERT_TRUE(ReadAllFromStream(fp, buf, sizeof(buf)) > 0u);
    ASSERT_TRUE(strstr(buf, "truncated") != NULL);

    /* DTLS 12-byte handshake header: KeyUpdate body starts at offset 12 */
    static const uint8_t dtlsKu[] = {
        0x18, 0x00, 0x00, 0x01, /* type=KeyUpdate, len=1 */
        0x00, 0x01,             /* msg_seq */
        0x00, 0x00, 0x00,       /* frag_off */
        0x00, 0x00, 0x01,       /* frag_len */
        0x01                    /* update_requested */
    };
    (void)fclose(fp);
    fp = tmpfile();
    ASSERT_TRUE(fp != NULL);
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_DTLS12, REC_TYPE_HANDSHAKE, dtlsKu, sizeof(dtlsKu), NULL, fp);
    ASSERT_TRUE(ReadAllFromStream(fp, buf, sizeof(buf)) > 0u);
    ASSERT_TRUE(strstr(buf, "[RECV] KeyUpdate") != NULL);
    ASSERT_TRUE(strstr(buf, "update_requested") != NULL);

    /* Raw TLS 1.3 ClientHello with known + unknown cipher suites and trust_anchors (0xCA34) extension.
     * Dumping an unknown cipher suite (0xFFFF) must NOT pollute the caller's BSL error stack across
     * fresh (no-stack), empty, or pre-populated error stacks. */
    uint8_t rawCh[64] = {0};
    uint32_t off = 0;
    rawCh[off++] = 0x01; /* ClientHello */
    rawCh[off++] = 0x00;
    rawCh[off++] = 0x00;
    rawCh[off++] = 53u;  /* body len = 2+32+1+6+2+2+8 = 53 */
    rawCh[off++] = 0x03;
    rawCh[off++] = 0x03; /* legacy version TLS 1.2 */
    off += 32u;          /* 32-byte random */
    rawCh[off++] = 0x00; /* session id len */
    rawCh[off++] = 0x00;
    rawCh[off++] = 0x04; /* cipher suites len */
    rawCh[off++] = 0x13;
    rawCh[off++] = 0x01; /* TLS_AES_128_GCM_SHA256 */
    rawCh[off++] = 0xff;
    rawCh[off++] = 0xff; /* unknown cipher suite */
    rawCh[off++] = 0x01;
    rawCh[off++] = 0x00; /* compression */
    rawCh[off++] = 0x00;
    rawCh[off++] = 0x08; /* extensions len = 8 */
    rawCh[off++] = 0xCA;
    rawCh[off++] = 0x34; /* trust_anchors */
    rawCh[off++] = 0x00;
    rawCh[off++] = 0x04; /* ext len = 4 */
    rawCh[off++] = 0x00;
    rawCh[off++] = 0x02; /* list len = 2 */
    rawCh[off++] = 0x01;
    rawCh[off++] = 0x2a; /* anchor id */
    (void)fclose(fp);
    fp = tmpfile();
    ASSERT_TRUE(fp != NULL);
#ifdef HITLS_BSL_ERR
    BSL_ERR_RemoveErrorStack(false);
#endif
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, rawCh, off, NULL, fp);
#ifdef HITLS_BSL_ERR
    ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
#endif
    ASSERT_TRUE(ReadAllFromStream(fp, buf, sizeof(buf)) > 0u);
    ASSERT_TRUE(strstr(buf, "[RECV] ClientHello") != NULL);
#ifdef HITLS_TLS_SUITE_AES_128_GCM_SHA256
    ASSERT_TRUE(strstr(buf, "TLS_AES_128_GCM_SHA256") != NULL);
#else
    ASSERT_TRUE(strstr(buf, "0x1301(unknown)") != NULL);
#endif
    ASSERT_TRUE(strstr(buf, "0xffff(unknown)") != NULL);
#ifdef HITLS_TLS_MTC
    ASSERT_TRUE(strstr(buf, "trust_anchors") != NULL);
#endif
#ifdef HITLS_BSL_ERR
    /* Pre-existing marked sentinel error MUST be preserved along with its mark */
    BSL_ERR_PushError(HITLS_INTERNAL_EXCEPTION, __FILE__, __LINE__);
    int32_t priorErr = BSL_ERR_PeekLastError();
    ASSERT_EQ(priorErr, HITLS_INTERNAL_EXCEPTION);
    ASSERT_EQ(BSL_ERR_SetMark(), BSL_SUCCESS);
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, rawCh, off, NULL, fp);
    ASSERT_EQ(BSL_ERR_PeekLastError(), priorErr);
    BSL_ERR_PushError(HITLS_INVALID_INPUT, __FILE__, __LINE__);
    ASSERT_EQ(BSL_ERR_PopToMark(), BSL_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), priorErr);
    ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
#endif

    /* TLCP / DTLCP CertificateVerify omits the 2-byte SignatureScheme prefix */
    static const uint8_t tlcpCv[] = {
        0x0f, 0x00, 0x00, 0x06, /* CertificateVerify, len=6 */
        0x00, 0x04,             /* sigLen=4 */
        0xde, 0xad, 0xbe, 0xef
    };
    (void)fclose(fp);
    fp = tmpfile();
    ASSERT_TRUE(fp != NULL);
    HITLS_HsMsgDumpCb(0, HITLS_VERSION_TLCP_DTLCP11, REC_TYPE_HANDSHAKE, tlcpCv, sizeof(tlcpCv), NULL, fp);
    ASSERT_TRUE(ReadAllFromStream(fp, buf, sizeof(buf)) > 0u);
    ASSERT_TRUE(strstr(buf, "[RECV] CertificateVerify") != NULL);
    ASSERT_TRUE(strstr(buf, "Signature algorithm:") == NULL);
    ASSERT_TRUE(strstr(buf, "Signature (4 bytes): de ad be ef") != NULL);

    /* arg == NULL defaults to stderr */
    ASSERT_TRUE(pipe(pipeFd) == 0);
    savedStderr = dup(STDERR_FILENO);
    ASSERT_TRUE(savedStderr >= 0);
    ASSERT_TRUE(dup2(pipeFd[1], STDERR_FILENO) >= 0);
    ASSERT_TRUE(close(pipeFd[1]) == 0);
    pipeFd[1] = -1;

    static const uint8_t tlsKu[] = {0x18, 0x00, 0x00, 0x01, 0x00};
    HITLS_HsMsgDumpCb(1, HITLS_VERSION_TLS13, REC_TYPE_HANDSHAKE, tlsKu, sizeof(tlsKu), NULL, NULL);
    ASSERT_TRUE(fflush(stderr) == 0);
    RestoreFd(savedStderr, STDERR_FILENO);
    savedStderr = -1;
    ssize_t n = read(pipeFd[0], buf, sizeof(buf) - 1u);
    ASSERT_TRUE(n > 0);
    buf[n] = '\0';
    ASSERT_TRUE(strstr(buf, "[SEND] KeyUpdate") != NULL);

EXIT:
    if (savedStderr >= 0) {
        RestoreFd(savedStderr, STDERR_FILENO);
    }
    if (pipeFd[0] >= 0) {
        (void)close(pipeFd[0]);
    }
    if (pipeFd[1] >= 0) {
        (void)close(pipeFd[1]);
    }
    if (fp != NULL) {
        (void)fclose(fp);
    }
#endif
}
/* END_CASE */
