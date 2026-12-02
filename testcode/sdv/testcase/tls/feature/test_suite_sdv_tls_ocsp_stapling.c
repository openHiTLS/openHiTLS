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
#include "hlt.h"
#include "logger.h"
#include "hitls_config.h"
#include "hitls_cert_type.h"
#include "hitls.h"
#include "hitls_error.h"
#include "hitls_status_request.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_ocsp.h"
#include "hitls_pki_errno.h"
#include "frame_tls.h"
#include "frame_link.h"
#include "frame_io.h"
#include "frame_msg.h"
#include "simulate_io.h"
#include "cert_callback.h"
#include "bsl_list.h"
#include "bsl_sal.h"
#include "tls.h"
#include "hs_msg.h"
#include "hs_extensions.h"
#include "hitls_session.h"
#include "parse_common.h"
#include "hitls_debug.h"
#include "hitls_pki_x509.h"
#include "bsl_err.h"
#include "crypto_test_util.h"
#include "rec_wrapper.h"
#include "alert.h"
#include "stub_utils.h"
#include "hitls_build.h"
#include "hitls_cert.h"
#include "hitls_custom_extensions.h"
#include "crypt_eal_md.h"
#include "crypt_eal_mac.h"
#include "crypt_errno.h"
#include "bsl_errno.h"
#include "bsl_bytes.h"
#include "rec.h"
int32_t ParseClientStatusRequest(ParsePacket *pkt, ClientHelloMsg *msg);
int32_t ParseServerStatusRequest(ParsePacket *pkt);
/* END_HEADER */

static ALERT_Description g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
static void TestSendAlertRecord(const TLS_Ctx *ctx, ALERT_Level level, ALERT_Description description)
{
    (void)ctx;
    (void)level;
    g_lastAlertDesc = description;
}

#define STAPLING_CERTS_PATH "../testdata/tls/certificate/der/ocsp_stapling/"
#define STAPLING_CLIENT_CERTS_PATH "../testdata/tls/certificate/der/rsa_pss_rsae/"

static void FreeOcspRespArray(HITLS_CERT_OcspResp **arr)
{
    if (arr == NULL) {
        return;
    }
    for (uint32_t i = 0; arr[i] != NULL; i++) {
        HITLS_OCSP_RespFree((HITLS_OCSP_Resp *)arr[i]);
    }
    BSL_SAL_Free(arr);
}

static HITLS_CERT_OcspResp **CreateOcspRespArrayFromFile(const char *file)
{
    FILE *fp = fopen(file, "rb");
    if (fp == NULL) {
        return NULL;
    }
    (void)fseek(fp, 0, SEEK_END);
    long len = ftell(fp);
    (void)fseek(fp, 0, SEEK_SET);
    if (len <= 0 || len >= (1 << 24)) {
        (void)fclose(fp);
        return NULL;
    }
    uint8_t *buf = (uint8_t *)BSL_SAL_Malloc((uint32_t)len);
    if (buf == NULL || fread(buf, 1, (size_t)len, fp) != (size_t)len) {
        BSL_SAL_FREE(buf);
        (void)fclose(fp);
        return NULL;
    }
    (void)fclose(fp);
    HITLS_CERT_OcspResp **arr = (HITLS_CERT_OcspResp **)BSL_SAL_Calloc(2, sizeof(HITLS_CERT_OcspResp *));
    if (arr == NULL) {
        BSL_SAL_FREE(buf);
        return NULL;
    }
    BSL_Buffer encode = {buf, (uint32_t)len};
    HITLS_OCSP_Resp *pkiResp = NULL;
    if (HITLS_OCSP_RespParseBuff(BSL_FORMAT_ASN1, &encode, &pkiResp) != HITLS_PKI_SUCCESS || pkiResp == NULL) {
        BSL_SAL_FREE(buf);
        BSL_SAL_Free(arr);
        return NULL;
    }
    arr[0] = (HITLS_CERT_OcspResp *)pkiResp;
    BSL_SAL_FREE(buf);
    return arr;
}

static HITLS_CERT_OcspResp **CreateTwoOcspRespArray(void)
{
    HITLS_CERT_OcspResp **arr = (HITLS_CERT_OcspResp **)BSL_SAL_Calloc(3, sizeof(HITLS_CERT_OcspResp *));
    if (arr == NULL) {
        return NULL;
    }
    uint32_t i = 0;
    HITLS_CERT_OcspResp **one = NULL;
    const char *files[2] = {STAPLING_CERTS_PATH "ee_ocsp_signer.der", STAPLING_CERTS_PATH "inter_ocsp.der"};
    for (i = 0; i < 2; i++) {
        one = CreateOcspRespArrayFromFile(files[i]);
        if (one == NULL) {
            FreeOcspRespArray(arr);
            return NULL;
        }
        arr[i] = one[0];
        BSL_SAL_Free(one);
    }
    return arr;
}

static HITLS_CERT_OcspResp **CreateOcspRespArray(void)
{
    return CreateOcspRespArrayFromFile(STAPLING_CERTS_PATH "ee_ocsp_issuer.der");
}

static int32_t LoadRsaStaplingCerts(HITLS_Config *config)
{
    int32_t ret = HITLS_CFG_LoadCertFile(config, STAPLING_CERTS_PATH "rsa_server.der", TLS_PARSE_FORMAT_ASN1);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    return HITLS_CFG_LoadKeyFile(config, STAPLING_CERTS_PATH "rsa_server.key.der", TLS_PARSE_FORMAT_ASN1);
}

static int32_t LoadStaplingCerts(HITLS_Config *config, bool isServer)
{
    HITLS_X509_Cert *root = NULL;
    HITLS_X509_Cert *inter = NULL;
    int32_t ret = HITLS_SUCCESS;
    if (isServer) {
        ret = HITLS_CFG_LoadCertFile(config, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
        ret = HITLS_CFG_LoadKeyFile(config, STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, STAPLING_CERTS_PATH "root.der", &root);
    if (ret == HITLS_PKI_SUCCESS) {
        ret = HITLS_CFG_AddCertToStore(config, (HITLS_CERT_X509 *)root, TLS_CERT_STORE_TYPE_DEFAULT, true);
    }
    if (ret == HITLS_SUCCESS && isServer) {
        ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, STAPLING_CERTS_PATH "inter.der", &inter);
        if (ret == HITLS_PKI_SUCCESS) {
            ret = HITLS_CFG_AddCertToStore(config, (HITLS_CERT_X509 *)inter, TLS_CERT_STORE_TYPE_DEFAULT, true);
        }
    }
    HITLS_X509_CertFree(root);
    HITLS_X509_CertFree(inter);
    return ret;
}

static int32_t LoadStaplingClientCerts(HITLS_Config *clientConfig, HITLS_Config *serverConfig)
{
    HITLS_X509_Cert *issuer = NULL;
    HITLS_X509_Cert *root = NULL;
    int32_t ret = HITLS_CFG_LoadCertFile(clientConfig,
        STAPLING_CLIENT_CERTS_PATH "rsa_dev.der", TLS_PARSE_FORMAT_ASN1);
    if (ret != HITLS_SUCCESS) {
        goto EXIT;
    }
    ret = HITLS_CFG_LoadKeyFile(clientConfig, STAPLING_CLIENT_CERTS_PATH "rsa_dev.key.der", TLS_PARSE_FORMAT_ASN1);
    if (ret != HITLS_SUCCESS) {
        goto EXIT;
    }
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, STAPLING_CLIENT_CERTS_PATH "rsa_intCa.der", &issuer);
    if (ret == HITLS_PKI_SUCCESS) {
        ret = HITLS_CFG_AddChainCert(clientConfig, (HITLS_CERT_X509 *)issuer, true);
    }
    if (ret != HITLS_SUCCESS) {
        goto EXIT;
    }
    ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, STAPLING_CLIENT_CERTS_PATH "rsa_root.der", &root);
    if (ret == HITLS_PKI_SUCCESS) {
        ret = HITLS_CFG_AddCertToStore(serverConfig, (HITLS_CERT_X509 *)root, TLS_CERT_STORE_TYPE_DEFAULT, true);
    }
EXIT:
    HITLS_X509_CertFree(issuer);
    HITLS_X509_CertFree(root);
    return ret;
}

static int32_t EnableStatefulSessionResume(HITLS_Config *config)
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

static int32_t DriveRenegotiationToComplete(FRAME_LinkObj *client, FRAME_LinkObj *server)
{
    uint8_t appData = 1;
    uint8_t backData = 0;
    uint32_t count = 0;
    uint32_t writeLen = 0;
    uint32_t readLen = 0;
    int32_t ret = HITLS_SUCCESS;
    int32_t clientRet = HITLS_SUCCESS;
    int32_t serverRet = HITLS_SUCCESS;
    for (count = 0; count < 30; count++) {
        writeLen = 0;
        clientRet = HITLS_Write(FRAME_GetTlsCtx(client), &appData, sizeof(appData), &writeLen);
        if (clientRet != HITLS_SUCCESS && clientRet != HITLS_REC_NORMAL_IO_BUSY &&
            clientRet != HITLS_REC_NORMAL_RECV_BUF_EMPTY) {
            return clientRet;
        }
        ret = FRAME_TrasferMsgBetweenLink(client, server);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
        readLen = 0;
        serverRet = HITLS_Read(FRAME_GetTlsCtx(server), &backData, sizeof(backData), &readLen);
        if (serverRet != HITLS_SUCCESS && serverRet != HITLS_REC_NORMAL_IO_BUSY &&
            serverRet != HITLS_REC_NORMAL_RECV_BUF_EMPTY) {
            return serverRet;
        }
        ret = FRAME_TrasferMsgBetweenLink(server, client);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
        if (clientRet == HITLS_SUCCESS && serverRet == HITLS_SUCCESS && writeLen == sizeof(appData) &&
            readLen == sizeof(backData) && backData == appData) {
            return HITLS_SUCCESS;
        }
    }
    return HITLS_INTERNAL_EXCEPTION;
}

STUB_DEFINE_RET4(int32_t, REC_Write, TLS_Ctx *, REC_Type, const uint8_t *, uint32_t);

#define STAPLING_MAX_CHAIN           4
#define STAPLING_MAX_MESSAGE         32
#define STAPLING_TRANSCRIPT_CAPACITY (128 * 1024)

typedef struct {
    uint32_t type;
    uint32_t offset;
    uint32_t length;
} StaplingTranscriptItem;

typedef struct {
    uint32_t clientCalls;                       /* Client status callback count. */
    uint32_t serverCalls;                       /* Server response callback count. */
    uint32_t responseSlotCount;                 /* Client response slots, including gaps. */
    bool callbackVisitedByCertIndex[STAPLING_MAX_CHAIN]; /* Certificate indices visited by the server callback. */
    int32_t clientResult;                       /* Configured client callback return value. */
    int32_t serverResult;                       /* Configured server callback return value. */
} StaplingCallbacks;

typedef struct {
    BSL_Buffer transcript;                       /* Raw handshake bytes for independent Finished calculation. */
    StaplingTranscriptItem items[128];           /* Message boundaries in transcript. */
    uint32_t count;                              /* Number of recorded handshake messages. */
    uint8_t master[48];                          /* TLS 1.2 master secret obtained from keylog. */
    uint32_t masterLen;                          /* Number of master secret bytes captured. */
} StaplingFinishedTrace;

typedef struct {
    bool verified;                               /* Certificate verification reported success. */
    bool chainReadable;                          /* The verification chain was read and encoded successfully. */
    uint32_t verifiedChainCount;                 /* Number of certificates in the verification chain. */
    BSL_Buffer verifiedChain[3];                 /* DER snapshots in verification-chain order. */
} StaplingVerifyTrace;

typedef struct {
    uint32_t messages[64];                       /* Captured handshake message types in wire order. */
    uint32_t count;                              /* Number of captured message types. */
} StaplingMessageOrder;

typedef struct {
    HITLS_Config *clientConfig;                  /* Client configuration owned by this test. */
    HITLS_Config *serverConfig;                  /* Server configuration owned by this test. */
    FRAME_LinkObj *client;                       /* Client FRAME link. */
    FRAME_LinkObj *server;                       /* Server FRAME link. */
    int32_t version;                             /* Protocol version under test. */

    HITLS_CERT_OcspResp **responses;             /* Server responses owned by this test, indexed by certificate. */
    uint32_t responseEntries;                    /* Number of loaded response slots. */
    bool responseEnabledByCertIndex[STAPLING_MAX_CHAIN]; /* Certificate indices allowed to supply responses. */
    BSL_Buffer received[STAPLING_MAX_CHAIN];     /* Response DER snapshots saved by the client callback. */
    StaplingCallbacks callbacks;                 /* Callback controls and observations. */

    FRAME_Msg *messages[STAPLING_MAX_MESSAGE];   /* Latest parsed messages, allocated only when captured. */
    uint32_t messageCount[STAPLING_MAX_MESSAGE]; /* Capture count by handshake type. */
    uint8_t clientAlert[2];                      /* Last client alert: level, description. */
    uint8_t serverAlert[2];                      /* Last server alert: level, description. */

    StaplingFinishedTrace *finished;             /* Optional trace borrowed from a Finished test. */
    StaplingVerifyTrace *verification;           /* Optional trace borrowed from a verification test. */
    StaplingMessageOrder *order;                 /* Optional trace borrowed from a message-order test. */
} StaplingRun;

static StaplingRun *g_staplingRun = NULL;

static bool StaplingCopy(BSL_Buffer *dst, const uint8_t *src, uint32_t len)
{
    uint8_t *copy = BSL_SAL_Dump(src, len);
    if (copy == NULL) {
        return false;
    }
    BSL_SAL_FREE(dst->data);
    dst->data = copy;
    dst->dataLen = len;
    return true;
}

static bool StaplingEqual(const BSL_Buffer *a, const BSL_Buffer *b)
{
    return a->dataLen == b->dataLen && a->data != NULL && b->data != NULL && memcmp(a->data, b->data, a->dataLen) == 0;
}

/**
 * @brief Append both directions of the client's handshake to the Finished transcript.
 * @param finishedTrace Finished test's transcript storage.
 * @param messageData Complete plaintext handshake message.
 * @param messageLength Handshake message length, including its header.
 */
static bool StaplingAppendHandshakeTranscript(
    StaplingFinishedTrace *finishedTrace, const uint8_t *messageData, uint32_t messageLength)
{
    StaplingTranscriptItem *item = NULL;

    if (finishedTrace->transcript.dataLen + messageLength > STAPLING_TRANSCRIPT_CAPACITY ||
        finishedTrace->count >= sizeof(finishedTrace->items) / sizeof(finishedTrace->items[0])) {
        return false;
    }
    item = &finishedTrace->items[finishedTrace->count++];
    item->type = messageData[0];
    item->offset = finishedTrace->transcript.dataLen;
    item->length = messageLength;
    memcpy(finishedTrace->transcript.data + item->offset, messageData, messageLength);
    finishedTrace->transcript.dataLen += messageLength;
    return true;
}

/**
 * @brief Parse and replace the cached handshake message of the selected type.
 * @param testContext Test context owning the parsed messages.
 * @param handshakeType Handshake type selected by the message callback.
 * @param messageData Complete plaintext handshake message.
 * @param messageLength Handshake message length, including its header.
 */
static bool StaplingParseAndCacheHandshake(StaplingRun *testContext, uint32_t handshakeType,
    const uint8_t *messageData, uint32_t messageLength)
{
    FRAME_Type frameType = {
        .versionType = testContext->version,
        .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = handshakeType,
        .transportType = testContext->version == HITLS_VERSION_DTLS12 ? BSL_UIO_UDP : BSL_UIO_TCP
    };
    FRAME_Msg *frameMessage = NULL;
    uint32_t parsedLength = 0;

    if (testContext->messages[handshakeType] == NULL) {
        testContext->messages[handshakeType] = BSL_SAL_Calloc(1, sizeof(FRAME_Msg));
    }
    frameMessage = testContext->messages[handshakeType];
    if (frameMessage == NULL) {
        return false;
    }
    FRAME_CleanMsg(&frameType, frameMessage);
    frameMessage->recType.data = REC_TYPE_HANDSHAKE;
    /* Message callbacks expose plaintext without a record header. */
    return FRAME_ParseMsgBody(&frameType, messageData, messageLength, frameMessage, &parsedLength) == HITLS_SUCCESS &&
        parsedLength == messageLength;
}

/**
 * @brief Observe sent alerts, the Finished transcript and selected handshake messages.
 * @param isWrite Nonzero for sent messages; zero for received messages.
 * @param tlsVersion Callback-reported version; parsing uses the configured test version.
 * @param contentType TLS record content type.
 * @param message Message bytes supplied by the TLS callback.
 * @param messageLength Number of message bytes.
 * @param connection Connection emitting the callback.
 * @param userData StaplingRun registered with this connection.
 */
static void StaplingMessageCallback(int32_t isWrite, int32_t tlsVersion, int32_t contentType,
    const void *message, uint32_t messageLength, HITLS_Ctx *connection, void *userData)
{
    StaplingRun *testContext = userData;
    const uint8_t *messageData = message;
    uint32_t handshakeType = 0;
    (void)tlsVersion;

    if (contentType == REC_TYPE_ALERT && isWrite != 0 && messageLength == 2) {
        memcpy(connection == FRAME_GetTlsCtx(testContext->client) ? testContext->clientAlert : testContext->serverAlert,
            messageData, 2);
    }
    if (connection != FRAME_GetTlsCtx(testContext->client) || contentType != REC_TYPE_HANDSHAKE ||
        messageLength < HS_MSG_HEADER_SIZE) {
        return;
    }
    handshakeType = messageData[0];
    if (handshakeType >= STAPLING_MAX_MESSAGE) {
        return;
    }
    if (testContext->finished != NULL) {
        ASSERT_TRUE(StaplingAppendHandshakeTranscript(testContext->finished, messageData, messageLength));
    }
    if (isWrite != 0 && handshakeType != CLIENT_HELLO) {
        return;
    }
    if (handshakeType == CLIENT_HELLO || handshakeType == SERVER_HELLO || handshakeType == CERTIFICATE ||
        handshakeType == CERTIFICATION_STATUS || handshakeType == FINISHED) {
        ASSERT_TRUE(StaplingParseAndCacheHandshake(testContext, handshakeType, messageData, messageLength));
    }
    testContext->messageCount[handshakeType]++;
    if (testContext->order != NULL) {
        ASSERT_TRUE(testContext->order->count <
            sizeof(testContext->order->messages) / sizeof(testContext->order->messages[0]));
        testContext->order->messages[testContext->order->count++] = handshakeType;
    }
EXIT:
    return;
}

/**
 * @brief Copy the borrowed peer list into owned DER snapshots, preserving empty slots.
 * @param testContext Test context owning the snapshots.
 * @param responseList Borrowed response array; NULL only when responseSlotCount is zero.
 * @param responseSlotCount Response slots, including gaps, bounded by STAPLING_MAX_CHAIN.
 */
static bool StaplingSaveClientResponseSnapshots(
    StaplingRun *testContext, HITLS_CERT_OcspResp *const responseList[], uint32_t responseSlotCount)
{
    uint32_t certificateIndex = 0;

    if (responseSlotCount > STAPLING_MAX_CHAIN || (responseSlotCount == 0 && responseList != NULL) ||
        (responseSlotCount != 0 && responseList == NULL)) {
        return false;
    }
    testContext->callbacks.responseSlotCount = responseSlotCount;
    for (certificateIndex = 0; certificateIndex < STAPLING_MAX_CHAIN; certificateIndex++) {
        BSL_SAL_FREE(testContext->received[certificateIndex].data);
        testContext->received[certificateIndex].dataLen = 0;
    }
    for (certificateIndex = 0; certificateIndex < responseSlotCount; certificateIndex++) {
        if (responseList[certificateIndex] != NULL &&
            HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)responseList[certificateIndex],
                &testContext->received[certificateIndex]) != HITLS_PKI_SUCCESS) {
            return false;
        }
    }
    return true;
}

/**
 * @brief Save client OCSP responses and return the configured callback decision.
 * @param clientCtx Client connection whose peer responses are ready.
 * @param userData StaplingRun owning the callback observations and decision.
 */
static int32_t StaplingClientStatusCallback(HITLS_Ctx *clientCtx, void *userData)
{
    StaplingRun *testContext = userData;
    HITLS_CERT_OcspResp **responseList = NULL;
    uint32_t responseSlotCount = 0;

    testContext->callbacks.clientCalls++;
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(clientCtx, &responseList, &responseSlotCount), HITLS_SUCCESS);
    ASSERT_TRUE(StaplingSaveClientResponseSnapshots(testContext, responseList, responseSlotCount));
    return testContext->callbacks.clientResult;
EXIT:
    return HITLS_STATUS_ERROR;
}

/**
 * @brief Supply the selected certificate's response and configured server decision.
 * @param serverCtx Server connection selecting its certificate.
 * @param certificate Borrowed certificate whose response is requested.
 * @param certificateIndex Wire-chain index; zero denotes the end-entity certificate.
 * @param outResponse Borrowed application response selected independently of the return code.
 * @param userData StaplingRun owning the response array and callback observations.
 */
static int32_t StaplingServerOcspResponseCallback(HITLS_Ctx *serverCtx, const HITLS_CERT_X509 *certificate,
    uint32_t certificateIndex, HITLS_CERT_OcspResp **outResponse, void *userData)
{
    StaplingRun *testContext = userData;

    testContext->callbacks.serverCalls++;
    *outResponse = NULL;
    ASSERT_TRUE(certificate != NULL);
    ASSERT_TRUE(certificateIndex < STAPLING_MAX_CHAIN);
    if (certificateIndex == 0) {
        ASSERT_TRUE(certificate == HITLS_GetCertificate(serverCtx));
    }
    testContext->callbacks.callbackVisitedByCertIndex[certificateIndex] = true;
    if (testContext->responses != NULL && certificateIndex < testContext->responseEntries &&
        testContext->responseEnabledByCertIndex[certificateIndex]) {
        *outResponse = testContext->responses[certificateIndex];
    }
    return testContext->callbacks.serverResult;
EXIT:
    return HITLS_STAPLING_ERROR;
}

static void StaplingReleaseLinks(StaplingRun *run)
{
    FRAME_FreeLink(run->client);
    FRAME_FreeLink(run->server);
    run->client = NULL;
    run->server = NULL;
}

static void StaplingFreeMessages(StaplingRun *run)
{
    FRAME_Type type = {0};
    uint32_t i = 0;
    type.versionType = run->version;
    type.recordType = REC_TYPE_HANDSHAKE;
    type.transportType = run->version == HITLS_VERSION_DTLS12 ? BSL_UIO_UDP : BSL_UIO_TCP;
    for (i = 0; i < STAPLING_MAX_MESSAGE; i++) {
        type.handshakeType = i;
        FRAME_CleanMsg(&type, run->messages[i]);
        BSL_SAL_FREE(run->messages[i]);
    }
}

static void StaplingFree(StaplingRun *run)
{
    uint32_t i = 0;
    STUB_RESTORE(REC_Write);
    ClearWrapper();
    StaplingReleaseLinks(run);
    HITLS_CFG_FreeConfig(run->clientConfig);
    HITLS_CFG_FreeConfig(run->serverConfig);
    FreeOcspRespArray(run->responses);
    StaplingFreeMessages(run);
    for (i = 0; i < STAPLING_MAX_CHAIN; i++) {
        BSL_SAL_FREE(run->received[i].data);
    }
    if (run->finished != NULL) {
        BSL_SAL_FREE(run->finished->transcript.data);
    }
    if (run->verification != NULL) {
        for (i = 0; i < 3; i++) {
            BSL_SAL_FREE(run->verification->verifiedChain[i].data);
        }
    }
    g_staplingRun = NULL;
    BSL_ERR_ClearError();
}

#define STATUS_REQUEST_TYPE_DEFAULT       (-2)
#define STATUS_REQUEST_TYPE_ENABLE        HITLS_STATUS_REQUEST_TYPE_OCSP
#define STATUS_REQUEST_TYPE_DISABLE       HITLS_STATUS_REQUEST_TYPE_DISABLE
#define STAPLING_COPY_CERTIFICATE         true
#define STAPLING_RESPONSE_COUNT_NONE      0
#define STAPLING_RESPONSE_COUNT_SINGLE    1

/**
 * Create base configurations and initialize callback observations before loading test data.
 */
static int32_t StaplingInitConfigs(StaplingRun *run, int32_t version, int32_t statusRequestType)
{
    uint16_t suite = version == HITLS_VERSION_TLS13 ? HITLS_AES_128_GCM_SHA256
                                                    : HITLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;

    run->version = version;
    run->callbacks.clientResult = HITLS_STATUS_OK;
    run->callbacks.serverResult = HITLS_STAPLING_SEND;
    run->responseEnabledByCertIndex[0] = true;

    if (version == HITLS_VERSION_TLS13) {
        run->clientConfig = HITLS_CFG_NewTLS13Config();
        run->serverConfig = HITLS_CFG_NewTLS13Config();
    } else if (version == HITLS_VERSION_DTLS12) {
        run->clientConfig = HITLS_CFG_NewDTLS12Config();
        run->serverConfig = HITLS_CFG_NewDTLS12Config();
    } else {
        run->clientConfig = HITLS_CFG_NewTLS12Config();
        run->serverConfig = HITLS_CFG_NewTLS12Config();
    }
    ASSERT_TRUE(run->clientConfig != NULL && run->serverConfig != NULL);

    ASSERT_EQ(HITLS_CFG_SetCipherSuites(run->clientConfig, &suite, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCipherSuites(run->serverConfig, &suite, 1), HITLS_SUCCESS);

    if (statusRequestType != STATUS_REQUEST_TYPE_DEFAULT) {
        ASSERT_EQ(HITLS_CFG_SetStatusRequestType(run->clientConfig, statusRequestType), HITLS_SUCCESS);
    }
    ASSERT_EQ(HITLS_CFG_SetStatusCb(run->clientConfig, StaplingClientStatusCallback, run), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetStaplingOneCertCb(run->serverConfig,StaplingServerOcspResponseCallback, run), HITLS_SUCCESS);

    return HITLS_SUCCESS;
EXIT:
    return HITLS_INTERNAL_EXCEPTION;
}

/**
 * @brief Load default CA certificates and the selected server certificate and key.
 * @param staplingRun Test context with both configurations already created.
 * @param serverCertFile Server certificate path.
 * @param serverCertFormat Server certificate encoding format.
 * @param serverKeyFile Server private-key path.
 * @param serverKeyFormat Server private-key encoding format.
 */
static int32_t StaplingLoadCertsAndKey(StaplingRun *staplingRun,
    const char *serverCertFile, int32_t serverCertFormat, const char *serverKeyFile, int32_t serverKeyFormat)
{
    HITLS_X509_Cert *rootCaCert = NULL;
    HITLS_X509_Cert *intermediateCaCert = NULL;
    int32_t ret = HITLS_INTERNAL_EXCEPTION;

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, STAPLING_CERTS_PATH "root.der", &rootCaCert), 0);
    ASSERT_EQ(HITLS_CFG_AddCertToStore(staplingRun->clientConfig, (HITLS_CERT_X509 *)rootCaCert,
                TLS_CERT_STORE_TYPE_DEFAULT, STAPLING_COPY_CERTIFICATE), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_AddCertToStore(staplingRun->serverConfig, (HITLS_CERT_X509 *)rootCaCert,
                TLS_CERT_STORE_TYPE_DEFAULT, STAPLING_COPY_CERTIFICATE), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, STAPLING_CERTS_PATH "inter.der", &intermediateCaCert), 0);
    ASSERT_EQ(HITLS_CFG_AddCertToStore(staplingRun->serverConfig, (HITLS_CERT_X509 *)intermediateCaCert,
                TLS_CERT_STORE_TYPE_DEFAULT, STAPLING_COPY_CERTIFICATE), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadCertFile(staplingRun->serverConfig, serverCertFile, serverCertFormat), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadKeyFile(staplingRun->serverConfig, serverKeyFile, serverKeyFormat), HITLS_SUCCESS);
    ret = HITLS_SUCCESS;
EXIT:
    HITLS_X509_CertFree(rootCaCert);
    HITLS_X509_CertFree(intermediateCaCert);
    return ret;
}

/**
 * @brief Load a response before replacing the array owned by the test.
 * @param staplingRun Test context owning the response array.
 * @param ocspResponseFile DER response path; NULL or an empty string clears the array.
 */
static int32_t StaplingLoadResponse(StaplingRun *staplingRun, const char *ocspResponseFile)
{
    HITLS_CERT_OcspResp **loadedResponses = NULL;

    if (ocspResponseFile != NULL && ocspResponseFile[0] != '\0') {
        loadedResponses = CreateOcspRespArrayFromFile(ocspResponseFile);
        ASSERT_TRUE(loadedResponses != NULL);
    }
    FreeOcspRespArray(staplingRun->responses);
    staplingRun->responses = loadedResponses;
    staplingRun->responseEntries = loadedResponses == NULL ? STAPLING_RESPONSE_COUNT_NONE
                                                           : STAPLING_RESPONSE_COUNT_SINGLE;
    return HITLS_SUCCESS;
EXIT:
    return HITLS_INVALID_INPUT;
}

/**
 * @brief Create links from the completed configurations and install message observers.
 * @param staplingRun Test context with final certificates, callbacks and protocol settings prepared.
 */
static int32_t StaplingNewLinks(StaplingRun *staplingRun)
{
    BSL_UIO_TransportType transportType = staplingRun->version == HITLS_VERSION_DTLS12 ? BSL_UIO_UDP : BSL_UIO_TCP;
    int32_t ret = HITLS_MEMALLOC_FAIL;

    g_staplingRun = staplingRun;
    staplingRun->client = FRAME_CreateLinkEx(staplingRun->clientConfig, transportType);
    staplingRun->server = FRAME_CreateLinkEx(staplingRun->serverConfig, transportType);
    ASSERT_TRUE(staplingRun->client != NULL && staplingRun->server != NULL);
    ret = HITLS_INTERNAL_EXCEPTION;
    ASSERT_TRUE(HITLS_SetMsgCb(FRAME_GetTlsCtx(staplingRun->client), StaplingMessageCallback) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_SetMsgCb(FRAME_GetTlsCtx(staplingRun->server), StaplingMessageCallback) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_SetMsgCbArg(FRAME_GetTlsCtx(staplingRun->client), staplingRun) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_SetMsgCbArg(FRAME_GetTlsCtx(staplingRun->server), staplingRun) == HITLS_SUCCESS);
    return HITLS_SUCCESS;
EXIT:
    return ret;
}

static int32_t StaplingPing(StaplingRun *run)
{
    uint8_t out[] = {'P', 'I', 'N', 'G'};
    uint8_t in[4] = {0};
    uint32_t written = 0;
    uint32_t read = 0;
    int32_t ret = HITLS_Write(FRAME_GetTlsCtx(run->client), out, sizeof(out), &written);
    if (ret != HITLS_SUCCESS || written != sizeof(out)) {
        return HITLS_INTERNAL_EXCEPTION;
    }
    ret = FRAME_TrasferMsgBetweenLink(run->client, run->server);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ret = HITLS_Read(FRAME_GetTlsCtx(run->server), in, sizeof(in), &read);
    return ret == HITLS_SUCCESS && read == sizeof(out) && memcmp(out, in, sizeof(out)) == 0 ? HITLS_SUCCESS :
                                                                                              HITLS_INTERNAL_EXCEPTION;
}

typedef struct {
    bool applied;
    bool valid;
} StaplingMutationResult;

static int32_t StaplingDeferRecord(TLS_Ctx *ctx, REC_Type type, const uint8_t *data, uint32_t len)
{
    (void)ctx;
    (void)type;
    (void)data;
    (void)len;
    STUB_RESTORE(REC_Write);
    return HITLS_REC_NORMAL_IO_BUSY;
}

/**
 * @test SDV_TLS_OCSP_STAPLING_SET_STATUS_REQUEST_TC001
 * @brief Inspect the actual ClientHello for default, disabled and enabled settings.
 * @param type Request setting: -2 keeps the default; -1 disables OCSP; 1 enables OCSP.
 * @expect Only an enabled request carries 01 00 00 00 00.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_SET_STATUS_REQUEST_TC001(int type)
{
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FrameUioUserData *ioData = NULL;
    FRAME_Type frameType = {
        .versionType = HITLS_VERSION_TLS12,
        .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CLIENT_HELLO,
        .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_HsExtArray8 *statusRequest = &msg.body.hsMsg.body.clientHello.statusRequest;
    uint32_t parseLen = 0;
    const uint8_t expected[] = {1, 0, 0, 0, 0};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure the selected OCSP request setting. */
    config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    if (type != -2) {
        ASSERT_EQ(HITLS_CFG_SetStatusRequestType(config, type), HITLS_SUCCESS);
    }

    /* 2. Send ClientHello from the client link. */
    client = FRAME_CreateLinkEx(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    ASSERT_EQ(HITLS_Connect(FRAME_GetTlsCtx(client)), HITLS_REC_NORMAL_RECV_BUF_EMPTY);

    /* 3. Parse ClientHello and check the exact status_request body. */
    ioData = BSL_UIO_GetUserData(client->io);
    ASSERT_TRUE(ioData != NULL);
    ASSERT_TRUE(ioData->sndMsg.len > 0);
    ASSERT_EQ(FRAME_ParseMsg(&frameType, ioData->sndMsg.msg, ioData->sndMsg.len, &msg, &parseLen), HITLS_SUCCESS);
    ASSERT_EQ(parseLen, ioData->sndMsg.len);
    ASSERT_EQ(msg.recType.data, REC_TYPE_HANDSHAKE);
    ASSERT_EQ(msg.body.hsMsg.type.data, CLIENT_HELLO);
    if (type == 1) {
        ASSERT_EQ(statusRequest->exState, INITIAL_FIELD);
        ASSERT_EQ(statusRequest->exType.data, HS_EX_TYPE_STATUS_REQUEST);
        ASSERT_EQ(statusRequest->exDataLen.data, sizeof(expected));
        ASSERT_EQ(statusRequest->exData.size, sizeof(expected));
        ASSERT_TRUE(statusRequest->exData.data != NULL);
        ASSERT_TRUE(memcmp(statusRequest->exData.data, expected, sizeof(expected)) == 0);
    } else {
        ASSERT_EQ(statusRequest->exState, MISSING_FIELD);
    }
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    FRAME_CleanMsg(&frameType, &msg);
    FRAME_FreeLink(client);
    HITLS_CFG_FreeConfig(config);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_SET_STATUS_REQUEST_TC002
 * @brief Invalid request types leave the ClientHello without status_request.
 * @param type Invalid request type to reject: 0 or 2.
 * @expect Reject 0 and 2 with HITLS_INVALID_INPUT and a NULL config with HITLS_NULL_INPUT.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_SET_STATUS_REQUEST_TC002(int type)
{
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FrameUioUserData *ioData = NULL;
    FRAME_Type frameType = {
        .versionType = HITLS_VERSION_TLS12,
        .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CLIENT_HELLO,
        .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    uint32_t parseLen = 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Create a client configuration with OCSP disabled. */
    config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);

    /* 2. Reject invalid request types and a NULL configuration. */
    ASSERT_EQ(HITLS_CFG_SetStatusRequestType(config, type), HITLS_INVALID_INPUT);
    ASSERT_EQ(HITLS_CFG_SetStatusRequestType(NULL, 1), HITLS_NULL_INPUT);

    /* 3. Send and parse ClientHello to confirm no request extension was added. */
    client = FRAME_CreateLinkEx(config, BSL_UIO_TCP);
    ASSERT_TRUE(client != NULL);
    ASSERT_EQ(HITLS_Connect(FRAME_GetTlsCtx(client)), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ioData = BSL_UIO_GetUserData(client->io);
    ASSERT_TRUE(ioData != NULL);
    ASSERT_TRUE(ioData->sndMsg.len > 0);
    ASSERT_EQ(FRAME_ParseMsg(&frameType, ioData->sndMsg.msg, ioData->sndMsg.len, &msg, &parseLen), HITLS_SUCCESS);
    ASSERT_EQ(parseLen, ioData->sndMsg.len);
    ASSERT_EQ(msg.recType.data, REC_TYPE_HANDSHAKE);
    ASSERT_EQ(msg.body.hsMsg.type.data, CLIENT_HELLO);
    ASSERT_EQ(msg.body.hsMsg.body.clientHello.statusRequest.exState, MISSING_FIELD);
EXIT:
    FRAME_CleanMsg(&frameType, &msg);
    FRAME_FreeLink(client);
    HITLS_CFG_FreeConfig(config);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_SET_CALLBACK_TC001
 * @brief Reject NULL configuration and connection handles for callback registration.
 * @expect Every registration returns HITLS_NULL_INPUT.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_SET_CALLBACK_TC001(void)
{
    StaplingRun run = {0};

    TestMemInit();

    /* 1. Reject NULL handles for configuration and connection callbacks. */
    ASSERT_EQ(HITLS_CFG_SetStatusCb(NULL, StaplingClientStatusCallback, &run), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_SetStatusCb(NULL, StaplingClientStatusCallback, &run), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_CFG_SetStaplingOneCertCb(NULL, StaplingServerOcspResponseCallback, &run), HITLS_NULL_INPUT);
    ASSERT_EQ(HITLS_SetStaplingOneCertCb(NULL, StaplingServerOcspResponseCallback, &run), HITLS_NULL_INPUT);
EXIT:
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_GET_PEER_RESP_TC001
 * @brief Query a connection before receiving any response.
 * @expect Replace both sentinel outputs with NULL and zero.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_GET_PEER_RESP_TC001(void)
{
    HITLS_Config *config = NULL;
    HITLS_Ctx *ctx = NULL;
    HITLS_CERT_OcspResp *sentinel = NULL;
    HITLS_CERT_OcspResp **list = &sentinel;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Create a connection without starting a handshake. */
    config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    ctx = HITLS_New(config);
    ASSERT_TRUE(ctx != NULL);

    /* 2. Query the response list and check both empty outputs. */
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(ctx, &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    HITLS_Free(ctx);
    HITLS_CFG_FreeConfig(config);
    BSL_ERR_ClearError();
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_GET_PEER_RESP_TC002
 * @brief Reject each NULL query parameter without modifying observable outputs.
 * @expect HITLS_NULL_INPUT and preserved sentinels.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_GET_PEER_RESP_TC002(void)
{
    HITLS_Config *config = NULL;
    HITLS_Ctx *ctx = NULL;
    HITLS_CERT_OcspResp *sentinel = NULL;
    HITLS_CERT_OcspResp **list = &sentinel;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Create a connection and preserve sentinel output values. */
    config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    ctx = HITLS_New(config);
    ASSERT_TRUE(ctx != NULL);

    /* 2. Reject a NULL connection without changing either output. */
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(NULL, &list, &count), HITLS_NULL_INPUT);
    ASSERT_TRUE(list == &sentinel);
    ASSERT_EQ(count, 99);

    /* 3. Reject each NULL output address and preserve the remaining output. */
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(ctx, NULL, &count), HITLS_NULL_INPUT);
    ASSERT_EQ(count, 99);

    ASSERT_EQ(HITLS_GetPeerOcspResponseList(ctx, &list, NULL), HITLS_NULL_INPUT);
    ASSERT_TRUE(list == &sentinel);
EXIT:
    HITLS_Free(ctx);
    HITLS_CFG_FreeConfig(config);
    BSL_ERR_ClearError();
}
/* END_CASE */

static void MutateServerHelloUnsolicitedOcsp(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS12, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = SERVER_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != SERVER_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.serverHello.extensions;
    for (item = msg.body.hsMsg.body.serverHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_UNSOLICITED_OCSP_TC001
 * @brief Inject unsolicited status_request into TLS 1.2 ServerHello.
 * @expect Exact public handshake error and fatal alert for the supplied extension.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_UNSOLICITED_OCSP_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_SERVER_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateServerHelloUnsolicitedOcsp};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare the requested TLS version and OCSP setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_DISABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Replace ServerHello extensions and drive the client receive path. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_PARSE_UNSUPPORTED_EXTENSION);

    /* 3. Check mutation execution and the fatal client alert. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_UNSUPPORTED_EXTENSION);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateServerHelloNonemptyOcsp(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS12, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = SERVER_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x01, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != SERVER_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.serverHello.extensions;
    for (item = msg.body.hsMsg.body.serverHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_NONEMPTY_OCSP_TC001
 * @brief Inject a nonempty status_request into TLS 1.2 ServerHello.
 * @expect Exact public handshake error and fatal alert for the supplied extension.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_NONEMPTY_OCSP_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_SERVER_HELLO, REC_TYPE_HANDSHAKE, false, &mutation, MutateServerHelloNonemptyOcsp};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare the requested TLS version and OCSP setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Replace ServerHello extensions and drive the client receive path. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_PARSE_INVALID_MSG_LEN);

    /* 3. Check mutation execution and the fatal client alert. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_DECODE_ERROR);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateTls13ServerHelloOcsp(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = SERVER_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != SERVER_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.serverHello.extensions;
    for (item = msg.body.hsMsg.body.serverHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_SERVER_HELLO_OCSP_TC001
 * @brief Inject status_request at the forbidden TLS 1.3 ServerHello position.
 * @expect Exact public handshake error and fatal alert for the supplied extension.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_SERVER_HELLO_OCSP_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_SERVER_HELLO, REC_TYPE_HANDSHAKE, false, &mutation, MutateTls13ServerHelloOcsp};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare the requested TLS version and OCSP setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Replace ServerHello extensions and drive the client receive path. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT),
              HITLS_MSG_HANDLE_UNSUPPORT_EXTENSION_TYPE);

    /* 3. Check mutation execution and the fatal client alert. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_ILLEGAL_PARAMETER);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateEntryUnsolicitedOcsp(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x09, 0x01, 0x00, 0x00, 0x05, 0x30, 0x03, 0x0a, 0x01,
        0x03
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_UNSOLICITED_OCSP_TC001
 * @brief TLS1.3 CertificateEntry: unsolicited valid tryLater.
 * @expect Reject the handshake with fatal unsupported_extension.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_UNSOLICITED_OCSP_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateEntryUnsolicitedOcsp};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_DISABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject the CertificateEntry extensions and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_NE(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the fatal alert and absence of an accepted response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_UNSUPPORTED_EXTENSION);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateEntryOneByteOcspHeader(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x01, 0x01
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_OCSP_HEADER_TC001
 * @brief TLS1.3 CertificateEntry: one-byte truncated vector header.
 * @expect Reject the handshake with fatal decode_error.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_OCSP_HEADER_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateEntryOneByteOcspHeader};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject the CertificateEntry extensions and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_NE(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the fatal alert and absence of an accepted response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_DECODE_ERROR);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateEntryTwoByteOcspHeader(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x02, 0x01, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_OCSP_HEADER_TC002
 * @brief TLS1.3 CertificateEntry: two-byte truncated vector header.
 * @expect Reject the handshake with fatal decode_error.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_OCSP_HEADER_TC002(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateEntryTwoByteOcspHeader};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject the CertificateEntry extensions and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_NE(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the fatal alert and absence of an accepted response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_DECODE_ERROR);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateEntryThreeByteOcspHeader(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x03, 0x01, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_OCSP_HEADER_TC003
 * @brief TLS1.3 CertificateEntry: three-byte truncated vector header.
 * @expect Reject the handshake with fatal decode_error.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_OCSP_HEADER_TC003(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateEntryThreeByteOcspHeader};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject the CertificateEntry extensions and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_NE(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the fatal alert and absence of an accepted response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_DECODE_ERROR);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateEntryStatusType(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_STATUS_TYPE_TC001
 * @brief TLS1.3 CertificateEntry: unsupported status_type=2.
 * @expect Reject the handshake with fatal decode_error.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_STATUS_TYPE_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &mutation, MutateCertificateEntryStatusType};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject the CertificateEntry extensions and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_NE(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the fatal alert and absence of an accepted response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_DECODE_ERROR);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateEntryOversizedResponseLength(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x05, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_RESPONSE_LENGTH_TC001
 * @brief TLS1.3 CertificateEntry: declared five DER bytes, actual one.
 * @expect Reject the handshake with fatal decode_error.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_RESPONSE_LENGTH_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateEntryOversizedResponseLength};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject the CertificateEntry extensions and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_NE(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the fatal alert and absence of an accepted response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_DECODE_ERROR);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateEntryEmptyResponse(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_EMPTY_RESPONSE_TC001
 * @brief TLS1.3 CertificateEntry: zero response length.
 * @expect Reject the handshake with fatal decode_error.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_EMPTY_RESPONSE_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateEntryEmptyResponse};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject the CertificateEntry extensions and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_NE(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the fatal alert and absence of an accepted response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_DECODE_ERROR);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateEntryNonSequenceDer(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_NON_SEQUENCE_DER_TC001
 * @brief TLS1.3 CertificateEntry: non-SEQUENCE DER.
 * @expect Reject the handshake with fatal bad_certificate_status_response.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_NON_SEQUENCE_DER_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateEntryNonSequenceDer};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject the CertificateEntry extensions and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_NE(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the fatal alert and absence of an accepted response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateEntryTruncatedDer(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x08, 0x01, 0x00, 0x00, 0x04, 0x30, 0x03, 0x0a, 0x01
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_TRUNCATED_DER_TC001
 * @brief TLS1.3 CertificateEntry: truncated DER status.
 * @expect Reject the handshake with fatal bad_certificate_status_response.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_TRUNCATED_DER_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateEntryTruncatedDer};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject the CertificateEntry extensions and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_NE(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the fatal alert and absence of an accepted response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateEntrySetTag(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x09, 0x01, 0x00, 0x00, 0x05, 0x31, 0x03, 0x0a, 0x01,
        0x03
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_SET_TAG_TC001
 * @brief TLS1.3 CertificateEntry: SET tag instead of SEQUENCE.
 * @expect Reject the handshake with fatal bad_certificate_status_response.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_SET_TAG_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &mutation, MutateCertificateEntrySetTag};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject the CertificateEntry extensions and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_NE(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the fatal alert and absence of an accepted response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateEntryResponseLengthOffByOne(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x09, 0x01, 0x00, 0x00, 0x06, 0x30, 0x03, 0x0a, 0x01,
        0x03
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_RESPONSE_LENGTH_TC002
 * @brief TLS1.3 CertificateEntry: DER length over-reported by one.
 * @expect Reject the handshake with fatal decode_error.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_RESPONSE_LENGTH_TC002(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateEntryResponseLengthOffByOne};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject the CertificateEntry extensions and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_NE(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the fatal alert and absence of an accepted response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_DECODE_ERROR);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateEntryDuplicateOcsp(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x09, 0x01, 0x00, 0x00, 0x05, 0x30, 0x03, 0x0a, 0x01,
        0x03, 0x00, 0x05, 0x00, 0x09, 0x01, 0x00, 0x00, 0x05, 0x30, 0x03, 0x0a,
        0x01, 0x03
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_DUPLICATE_OCSP_TC001
 * @brief TLS1.3 duplicate status_request within one CertificateEntry.
 * @expect Reject the handshake with fatal illegal_parameter.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CERTIFICATE_ENTRY_DUPLICATE_OCSP_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateEntryDuplicateOcsp};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject the CertificateEntry extensions and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_NE(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the fatal alert and absence of an accepted response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_ILLEGAL_PARAMETER);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateEncryptedExtensionsRequestedOcsp(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = ENCRYPTED_EXTENSIONS, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != ENCRYPTED_EXTENSIONS) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.encryptedExtensions.extensions;
    for (item = msg.body.hsMsg.body.encryptedExtensions.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_ENCRYPTED_EXTENSIONS_REQUESTED_OCSP_TC001
 * @brief TLS1.3 EncryptedExtensions status_request, request=1.
 * @expect Reject the extension at this message position with the specified fatal alert.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_ENCRYPTED_EXTENSIONS_REQUESTED_OCSP_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_ENCRYPTED_EXTENSIONS, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateEncryptedExtensionsRequestedOcsp};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare TLS 1.3 with the selected OCSP request setting. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject status_request into EncryptedExtensions. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_PARSE_UNSUPPORTED_EXTENSION);

    /* 3. Check the rejected extension and exact fatal alert. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_ILLEGAL_PARAMETER);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */


static void MutateCertificateStatusType(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    const uint8_t replacement[] = {
        0x02, 0x00, 0x00, 0x01, 0x00
    };
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATION_STATUS) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    if (sizeof(replacement) + HS_MSG_HEADER_SIZE > capacity) {
        return;
    }
    memcpy(p + HS_MSG_HEADER_SIZE, replacement, sizeof(replacement));
    BSL_Uint24ToByte(sizeof(replacement), p + 1);
    *len = HS_MSG_HEADER_SIZE + sizeof(replacement);
    mutation->valid = true;
    if (*len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CERTIFICATE_STATUS_TYPE_TC001
 * @brief TLS1.2 CertificateStatus: unsupported status_type=2.
 * @expect Exact error, fatal alert and no stored response.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CERTIFICATE_STATUS_TYPE_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE_STATUS, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateStatusType};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare an acknowledged TLS 1.2 OCSP response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Replace CertificateStatus with the supplied body and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_MSG_HANDLE_OCSP_STATUS_ERR);

    /* 3. Check the fatal alert and empty peer response list. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_DECODE_ERROR);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateStatusEmptyResponse(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    const uint8_t replacement[] = {
        0x01, 0x00, 0x00, 0x00
    };
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATION_STATUS) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    if (sizeof(replacement) + HS_MSG_HEADER_SIZE > capacity) {
        return;
    }
    memcpy(p + HS_MSG_HEADER_SIZE, replacement, sizeof(replacement));
    BSL_Uint24ToByte(sizeof(replacement), p + 1);
    *len = HS_MSG_HEADER_SIZE + sizeof(replacement);
    mutation->valid = true;
    if (*len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CERTIFICATE_STATUS_EMPTY_RESPONSE_TC001
 * @brief TLS1.2 CertificateStatus: zero DER length.
 * @expect Exact error, fatal alert and no stored response.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CERTIFICATE_STATUS_EMPTY_RESPONSE_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE_STATUS, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateStatusEmptyResponse};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare an acknowledged TLS 1.2 OCSP response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Replace CertificateStatus with the supplied body and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_MSG_HANDLE_OCSP_STATUS_ERR);

    /* 3. Check the fatal alert and empty peer response list. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_DECODE_ERROR);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateCertificateStatusInvalidDer(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    const uint8_t replacement[] = {
        0x01, 0x00, 0x00, 0x01, 0x00
    };
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATION_STATUS) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    if (sizeof(replacement) + HS_MSG_HEADER_SIZE > capacity) {
        return;
    }
    memcpy(p + HS_MSG_HEADER_SIZE, replacement, sizeof(replacement));
    BSL_Uint24ToByte(sizeof(replacement), p + 1);
    *len = HS_MSG_HEADER_SIZE + sizeof(replacement);
    mutation->valid = true;
    if (*len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CERTIFICATE_STATUS_INVALID_DER_TC001
 * @brief TLS1.2 CertificateStatus: invalid DER 00.
 * @expect Exact error, fatal alert and no stored response.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CERTIFICATE_STATUS_INVALID_DER_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE_STATUS, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateCertificateStatusInvalidDer};
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare an acknowledged TLS 1.2 OCSP response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Replace CertificateStatus with the supplied body and drive the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_MSG_HANDLE_OCSP_STATUS_ERR);

    /* 3. Check the fatal alert and empty peer response list. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @brief Check TLS 1.2 CertificateStatus fields and response DER.
 * @param testContext Test context containing parsed handshake messages.
 * @param expectedResponseDer Expected DER; NULL requires no CertificateStatus.
 */
static bool StaplingCheckTls12CertificateStatus(const StaplingRun *testContext, const BSL_Buffer *expectedResponseDer)
{
    const FRAME_Msg *message = testContext->messages[CERTIFICATION_STATUS];
    const FRAME_CertificateStatusMsg *status = NULL;
    BSL_Buffer actualResponseDer = {0};
    bool result = false;

    if (expectedResponseDer == NULL) {
        ASSERT_TRUE(message == NULL);
    } else {
        ASSERT_TRUE(message != NULL);
        status = &message->body.hsMsg.body.certificateStatus;
        ASSERT_EQ(status->statusType.data, HITLS_STATUS_REQUEST_TYPE_OCSP);
        ASSERT_EQ(status->responseLen.data, status->response.size);
        actualResponseDer.data = status->response.data;
        actualResponseDer.dataLen = status->response.size;
        ASSERT_TRUE(StaplingEqual(expectedResponseDer, &actualResponseDer));
    }
    result = true;
EXIT:
    return result;
}

/**
 * @brief Check TLS 1.3 CertificateEntry OCSP extensions and response DER.
 * @param testContext Test context containing parsed handshake messages.
 * @param expectedResponses DER by certificate index; empty slots require no extension.
 * @param expectedSlotCount Expected slots, including gaps; later certificate entries must have no OCSP extension.
 */
static bool StaplingCheckTls13CertificateResponses(
    const StaplingRun *testContext, const BSL_Buffer expectedResponses[], uint32_t expectedSlotCount)
{
    const FrameCertItem *certificateEntry = testContext->messages[CERTIFICATE] == NULL ? NULL :
        testContext->messages[CERTIFICATE]->body.hsMsg.body.certificate.certItem;
    const FRAME_Extension *statusExtension = NULL;
    const FRAME_CertificateStatusMsg *status = NULL;
    BSL_Buffer actualResponseDer = {0};
    uint32_t certificateIndex = 0;
    bool result = false;

    ASSERT_TRUE(expectedSlotCount == 0 || expectedResponses != NULL);
    for (; certificateEntry != NULL; certificateEntry = certificateEntry->next, certificateIndex++) {
        statusExtension = FRAME_FindExtension(certificateEntry->extensionItems, HS_EX_TYPE_STATUS_REQUEST);
        if (certificateIndex >= expectedSlotCount || expectedResponses[certificateIndex].data == NULL) {
            ASSERT_TRUE(statusExtension == NULL);
            continue;
        }
        ASSERT_TRUE(statusExtension != NULL);
        ASSERT_TRUE(FRAME_FindExtension(statusExtension->next, HS_EX_TYPE_STATUS_REQUEST) == NULL);
        status = &statusExtension->certStatus;
        ASSERT_EQ(status->statusType.data, HITLS_STATUS_REQUEST_TYPE_OCSP);
        ASSERT_EQ(status->responseLen.data, status->response.size);
        actualResponseDer.data = status->response.data;
        actualResponseDer.dataLen = status->response.size;
        ASSERT_TRUE(StaplingEqual(&expectedResponses[certificateIndex], &actualResponseDer));
    }
    ASSERT_TRUE(certificateIndex >= expectedSlotCount);
    result = true;
EXIT:
    return result;
}

/**
 * @brief Check response DER snapshots saved by the client status callback.
 * @param testContext Test context owning the callback snapshots.
 * @param expectedResponses DER by certificate index; empty slots require no snapshot.
 * @param expectedSlotCount Expected slots, including gaps; later snapshot slots must be empty.
 */
static bool StaplingCheckStatusCallbackSnapshots(
    const StaplingRun *testContext, const BSL_Buffer expectedResponses[], uint32_t expectedSlotCount)
{
    uint32_t certificateIndex = 0;
    bool result = false;

    ASSERT_TRUE(expectedSlotCount <= STAPLING_MAX_CHAIN);
    ASSERT_TRUE(expectedSlotCount == 0 || expectedResponses != NULL);
    for (certificateIndex = 0; certificateIndex < STAPLING_MAX_CHAIN; certificateIndex++) {
        if (certificateIndex < expectedSlotCount && expectedResponses[certificateIndex].data != NULL) {
            ASSERT_TRUE(StaplingEqual(&expectedResponses[certificateIndex], &testContext->received[certificateIndex]));
        } else {
            ASSERT_TRUE(testContext->received[certificateIndex].data == NULL);
        }
    }
    result = true;
EXIT:
    return result;
}

/**
 * @brief Check the client OCSP response list through the public API.
 * @param clientCtx Client connection queried during the handshake.
 * @param expectedResponses DER by certificate index; empty slots require NULL list entries.
 * @param expectedSlotCount Expected list length, including gaps.
 */
static bool StaplingCheckClientOcspResponseList(
    HITLS_Ctx *clientCtx, const BSL_Buffer expectedResponses[], uint32_t expectedSlotCount)
{
    HITLS_CERT_OcspResp **responseList = NULL;
    BSL_Buffer actualResponseDer = {0};
    uint32_t responseSlotCount = 99;
    uint32_t certificateIndex = 0;
    bool result = false;

    ASSERT_TRUE(expectedSlotCount == 0 || expectedResponses != NULL);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(clientCtx, &responseList, &responseSlotCount), HITLS_SUCCESS);
    ASSERT_EQ(responseSlotCount, expectedSlotCount);
    if (responseSlotCount == 0) {
        ASSERT_TRUE(responseList == NULL);
    } else {
        ASSERT_TRUE(responseList != NULL);
    }
    for (certificateIndex = 0; certificateIndex < responseSlotCount; certificateIndex++) {
        if (expectedResponses[certificateIndex].data == NULL) {
            ASSERT_TRUE(responseList[certificateIndex] == NULL);
            continue;
        }
        ASSERT_TRUE(responseList[certificateIndex] != NULL);
        ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)responseList[certificateIndex],
            &actualResponseDer), HITLS_PKI_SUCCESS);
        ASSERT_TRUE(StaplingEqual(&expectedResponses[certificateIndex], &actualResponseDer));
        BSL_SAL_FREE(actualResponseDer.data);
        actualResponseDer.dataLen = 0;
    }
    result = true;
EXIT:
    BSL_SAL_FREE(actualResponseDer.data);
    return result;
}

/**
 * @brief Check that the public API returns a NULL OCSP response list of length zero.
 * @param clientCtx Client connection queried before responses arrive or after handshake cleanup.
 */
static bool StaplingCheckClientOcspResponseListEmpty(HITLS_Ctx *clientCtx)
{
    HITLS_CERT_OcspResp **responseList = NULL;
    uint32_t responseSlotCount = 99;
    bool result = false;

    ASSERT_EQ(HITLS_GetPeerOcspResponseList(clientCtx, &responseList, &responseSlotCount), HITLS_SUCCESS);
    ASSERT_TRUE(responseList == NULL);
    ASSERT_EQ(responseSlotCount, 0);
    result = true;
EXIT:
    return result;
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_NEGOTIATE_TC001
 * @brief TLS 1.2 without an OCSP request omits acknowledgment and response.
 * @expect No status_request, callbacks or CertificateStatus; application data succeeds.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_NEGOTIATE_TC001(void)
{
    StaplingRun run = {0};
    const FRAME_HsExtArray8 *clientRequest = NULL;
    const FRAME_HsExtArray8 *serverRequest = NULL;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure TLS 1.2 with OCSP disabled and no server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_DISABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    /* 2. Complete the handshake and check the request, acknowledgment and callback count. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_TRUE(run.messages[CLIENT_HELLO] != NULL && run.messages[SERVER_HELLO] != NULL);
    clientRequest = &run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest;
    serverRequest = &run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest;
    ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, NULL));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, NULL, 0));
    ASSERT_EQ(run.callbacks.clientCalls, 0);
    ASSERT_EQ(run.callbacks.serverCalls, 0);
    ASSERT_TRUE(clientRequest->exState == MISSING_FIELD);
    ASSERT_TRUE(serverRequest->exState == MISSING_FIELD);
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 0);

    /* 3. Check response cleanup and application data exchange. */
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(StaplingPing(&run), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_NEGOTIATE_TC002
 * @brief TLS 1.2 accepts an OCSP request without server acknowledgment or response.
 * @expect ClientHello requests OCSP; no server acknowledgment or response; one client callback.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_NEGOTIATE_TC002(void)
{
    StaplingRun run = {0};
    const FRAME_HsExtArray8 *clientRequest = NULL;
    const FRAME_HsExtArray8 *serverRequest = NULL;
    const uint8_t requestBody[] = {1, 0, 0, 0, 0};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure TLS 1.2 with OCSP enabled and no server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    /* 2. Complete the handshake and check the request, acknowledgment and callback count. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_TRUE(run.messages[CLIENT_HELLO] != NULL && run.messages[SERVER_HELLO] != NULL);
    clientRequest = &run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest;
    serverRequest = &run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest;
    ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, NULL));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, NULL, 0));
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    ASSERT_TRUE(clientRequest->exState != MISSING_FIELD);
    ASSERT_EQ(clientRequest->exData.size, sizeof(requestBody));
    ASSERT_TRUE(memcmp(clientRequest->exData.data, requestBody, sizeof(requestBody)) == 0);
    ASSERT_TRUE(serverRequest->exState == MISSING_FIELD);
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 0);

    /* 3. Check response cleanup and application data exchange. */
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(StaplingPing(&run), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void AddServerHelloEmptyOcspAcknowledgment(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS12, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = SERVER_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != SERVER_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.serverHello.extensions;
    for (item = msg.body.hsMsg.body.serverHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_EMPTY_OCSP_ACK_TC001
 * @brief Add an empty ServerHello OCSP acknowledgment without CertificateStatus.
 * @expect Empty acknowledgment, no CertificateStatus, one client callback and a successful handshake.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_EMPTY_OCSP_ACK_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_SERVER_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        AddServerHelloEmptyOcspAcknowledgment};
    const FRAME_HsExtArray8 *clientRequest = NULL;
    const FRAME_HsExtArray8 *serverRequest = NULL;
    const uint8_t requestBody[] = {1, 0, 0, 0, 0};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure TLS 1.2 with OCSP enabled and no server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    /* 2. Inject an empty ServerHello acknowledgment without CertificateStatus. */
    RegisterWrapper(wrapper);

    /* 3. Complete the handshake and check the request, acknowledgment and callback count. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_TRUE(run.messages[CLIENT_HELLO] != NULL && run.messages[SERVER_HELLO] != NULL);
    clientRequest = &run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest;
    serverRequest = &run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest;
    ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, NULL));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, NULL, 0));
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    ASSERT_TRUE(clientRequest->exState != MISSING_FIELD);
    ASSERT_EQ(clientRequest->exData.size, sizeof(requestBody));
    ASSERT_TRUE(memcmp(clientRequest->exData.data, requestBody, sizeof(requestBody)) == 0);
    ASSERT_TRUE(serverRequest->exState != MISSING_FIELD);
    ASSERT_EQ(serverRequest->exData.size, 0);
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 0);

    /* 4. Check response cleanup and application data exchange. */
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(StaplingPing(&run), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_NEGOTIATE_TC004
 * @brief TLS 1.2 acknowledges the request and delivers the matching CertificateStatus.
 * @expect Empty acknowledgment, one CertificateStatus and unchanged response DER.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_NEGOTIATE_TC004(void)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    const FRAME_HsExtArray8 *clientRequest = NULL;
    const FRAME_HsExtArray8 *serverRequest = NULL;
    const uint8_t requestBody[] = {1, 0, 0, 0, 0};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure TLS 1.2 with OCSP enabled and a matching response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    /* 2. Complete the handshake and check the request, acknowledgment and callback count. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_TRUE(run.messages[CLIENT_HELLO] != NULL && run.messages[SERVER_HELLO] != NULL);
    clientRequest = &run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest;
    serverRequest = &run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest;
    ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, &expectedResponseDer));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    ASSERT_TRUE(clientRequest->exState != MISSING_FIELD);
    ASSERT_EQ(clientRequest->exData.size, sizeof(requestBody));
    ASSERT_TRUE(memcmp(clientRequest->exData.data, requestBody, sizeof(requestBody)) == 0);
    ASSERT_TRUE(serverRequest->exState != MISSING_FIELD);
    ASSERT_EQ(serverRequest->exData.size, 0);
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 1);

    /* 3. Check response cleanup and application data exchange. */
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(StaplingPing(&run), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_NEGOTIATE_TC001
 * @brief TLS 1.3 without an OCSP request omits the certificate response.
 * @expect No OCSP request, notification or certificate response; no CertificateStatus.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_NEGOTIATE_TC001(void)
{
    StaplingRun run = {0};
    const FRAME_HsExtArray8 *clientRequest = NULL;
    const FRAME_HsExtArray8 *serverRequest = NULL;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure TLS 1.3 with OCSP disabled and no server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_DISABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    /* 2. Complete the handshake and check the request, acknowledgment and callback count. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_TRUE(run.messages[CLIENT_HELLO] != NULL && run.messages[SERVER_HELLO] != NULL);
    clientRequest = &run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest;
    serverRequest = &run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest;
    ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, NULL, 0));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, NULL, 0));
    ASSERT_EQ(run.callbacks.clientCalls, 0);
    ASSERT_EQ(run.callbacks.serverCalls, 0);
    ASSERT_TRUE(clientRequest->exState == MISSING_FIELD);
    ASSERT_TRUE(serverRequest->exState == MISSING_FIELD);
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 0);

    /* 3. Check response cleanup and application data exchange. */
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(StaplingPing(&run), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_NEGOTIATE_TC002
 * @brief TLS 1.3 accepts an OCSP request without a certificate response.
 * @expect ClientHello requests OCSP; no certificate response or CertificateStatus; one client callback.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_NEGOTIATE_TC002(void)
{
    StaplingRun run = {0};
    const FRAME_HsExtArray8 *clientRequest = NULL;
    const FRAME_HsExtArray8 *serverRequest = NULL;
    const uint8_t requestBody[] = {1, 0, 0, 0, 0};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure TLS 1.3 with OCSP enabled and no server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    /* 2. Complete the handshake and check the request, acknowledgment and callback count. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_TRUE(run.messages[CLIENT_HELLO] != NULL && run.messages[SERVER_HELLO] != NULL);
    clientRequest = &run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest;
    serverRequest = &run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest;
    ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, NULL, 0));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, NULL, 0));
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    ASSERT_TRUE(clientRequest->exState != MISSING_FIELD);
    ASSERT_EQ(clientRequest->exData.size, sizeof(requestBody));
    ASSERT_TRUE(memcmp(clientRequest->exData.data, requestBody, sizeof(requestBody)) == 0);
    ASSERT_TRUE(serverRequest->exState == MISSING_FIELD);
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 0);

    /* 3. Check response cleanup and application data exchange. */
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(StaplingPing(&run), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_NEGOTIATE_TC003
 * @brief TLS 1.3 delivers the matching response in CertificateEntry.
 * @expect One callback, unchanged response DER in CertificateEntry and no CertificateStatus.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_NEGOTIATE_TC003(void)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    const FRAME_HsExtArray8 *clientRequest = NULL;
    const FRAME_HsExtArray8 *serverRequest = NULL;
    const uint8_t requestBody[] = {1, 0, 0, 0, 0};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure TLS 1.3 with OCSP enabled and a matching response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    /* 2. Complete the handshake and check the request, acknowledgment and callback count. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_TRUE(run.messages[CLIENT_HELLO] != NULL && run.messages[SERVER_HELLO] != NULL);
    clientRequest = &run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest;
    serverRequest = &run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest;
    ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    ASSERT_TRUE(clientRequest->exState != MISSING_FIELD);
    ASSERT_EQ(clientRequest->exData.size, sizeof(requestBody));
    ASSERT_TRUE(memcmp(clientRequest->exData.data, requestBody, sizeof(requestBody)) == 0);
    ASSERT_TRUE(serverRequest->exState == MISSING_FIELD);
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 0);

    /* 3. Check response cleanup and application data exchange. */
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(StaplingPing(&run), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_SET_CLIENT_CB_TC002
 * @brief Clearing inherited or overridden notification callbacks does not restore the config callback.
 * @param override 0 clears the inherited callback; 1 installs a connection override before clearing it.
 * @expect No notification, successful handshake and a received response.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_SET_CLIENT_CB_TC002(int override)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    StaplingRun other = {0};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure an inherited callback and optional connection override. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    if (override != 0) {
        ASSERT_EQ(HITLS_SetStatusCb(FRAME_GetTlsCtx(run.client), StaplingClientStatusCallback, &other), HITLS_SUCCESS);
    }

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0], &expectedResponseDer), 0);

    /* 2. Clear the callback and inspect the response before Finished. */
    ASSERT_EQ(HITLS_SetStatusCb(FRAME_GetTlsCtx(run.client), NULL, NULL), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, TRY_RECV_FINISH), HITLS_SUCCESS);
    ASSERT_TRUE(StaplingCheckClientOcspResponseList(FRAME_GetTlsCtx(run.client), &expectedResponseDer, 1));

    /* 3. Finish the handshake and check that neither callback ran. */
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(run.callbacks.clientCalls, 0);
    ASSERT_EQ(other.callbacks.clientCalls, 0);
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 1);
    ASSERT_EQ(run.messages[CERTIFICATION_STATUS]->body.hsMsg.body.certificateStatus.statusType.data,
              HITLS_STATUS_REQUEST_TYPE_OCSP);
    ASSERT_TRUE(run.messages[CERTIFICATION_STATUS]->body.hsMsg.body.certificateStatus.response.size > 0);
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_SET_SERVER_CB_TC002
 * @brief Clearing a connection callback suppresses inherited and overridden providers.
 * @param override 0 clears the inherited provider; 1 installs a connection override before clearing it.
 * @expect No provider call, acknowledgment or CertificateStatus.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_SET_SERVER_CB_TC002(int override)
{
    StaplingRun run = {0};
    StaplingRun other = {0};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure an inherited provider and optional connection override. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    if (override != 0) {
        ASSERT_EQ(HITLS_SetStaplingOneCertCb(FRAME_GetTlsCtx(run.server),
            StaplingServerOcspResponseCallback, &other), HITLS_SUCCESS);
    }

    /* 2. Clear the provider and complete the handshake. */
    ASSERT_EQ(HITLS_SetStaplingOneCertCb(FRAME_GetTlsCtx(run.server), NULL, NULL), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check that neither provider nor OCSP wire messages were used. */
    ASSERT_EQ(run.callbacks.serverCalls, 0);
    ASSERT_EQ(other.callbacks.serverCalls, 0);
    ASSERT_TRUE(run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest.exState == MISSING_FIELD);
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 0);
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_CLIENT_CALLBACK_TC001
 * @brief Read OCSP responses or an empty list inside the client status callback.
 * @param version Protocol version: HITLS_VERSION_TLS12 or HITLS_VERSION_TLS13.
 * @param offered Server response availability: 0 omits the response; 1 provides a matching response.
 * @expect One notification exposes the expected response list; the handshake succeeds.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_CLIENT_CALLBACK_TC001(int version, int offered)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    uint32_t expectedSlotCount = offered != 0 ? 1 : 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Register the client callback and prepare the expected response. */
    ASSERT_EQ(StaplingInitConfigs(&run, version, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    if (offered != 0) {
        ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
    }
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetStatusCb(FRAME_GetTlsCtx(run.client), StaplingClientStatusCallback, &run), HITLS_SUCCESS);

    if (expectedSlotCount != 0) {
        ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
            &expectedResponseDer), HITLS_PKI_SUCCESS);
    }

    /* 2. Complete the handshake through the public TLS path. */
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check callback notification, response slots and received DER. */
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    ASSERT_EQ(run.callbacks.responseSlotCount, expectedSlotCount);
    if (version == HITLS_VERSION_TLS12) {
        ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, expectedSlotCount == 0 ? NULL : &expectedResponseDer));
    } else {
        ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, &expectedResponseDer, expectedSlotCount));
    }
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, expectedSlotCount));
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_CLIENT_CALLBACK_TC002
 * @brief Reject/error terminates the connection; a fresh connection can exchange PING.
 * @param version Protocol version: HITLS_VERSION_TLS12 or HITLS_VERSION_TLS13.
 * @param offered Server response availability: 0 omits the response; 1 provides a matching response.
 * @param decision Client callback return value: HITLS_STATUS_REJECT or HITLS_STATUS_ERROR.
 * @param expected Expected handshake return code.
 * @param alert Expected fatal client alert description.
 * @expect Exact fatal error, alert, blocked reads/writes and successful recovery.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_CLIENT_CALLBACK_TC002(int version, int offered, int decision, int expected, int alert)
{
    StaplingRun run = {0};
    uint8_t ping[] = {'P', 'I', 'N', 'G'};
    uint8_t received[4] = {0};
    uint32_t length = 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure the client callback to reject or report an error. */
    ASSERT_EQ(StaplingInitConfigs(&run, version, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    if (offered != 0) {
        ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
    }
    run.callbacks.clientResult = decision;

    /* 2. Check handshake failure, the fatal alert and blocked application I/O. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), expected);
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], alert);
    ASSERT_EQ(HITLS_Write(FRAME_GetTlsCtx(run.client), ping, sizeof(ping), &length), HITLS_CM_LINK_FATAL_ALERTED);
    ASSERT_EQ(length, 0);
    ASSERT_EQ(HITLS_Read(FRAME_GetTlsCtx(run.client), received, sizeof(received), &length),
              HITLS_CM_LINK_FATAL_ALERTED);
    ASSERT_EQ(length, 0);

    /* 3. Create fresh links with an accepting callback and exchange PING. */
    StaplingReleaseLinks(&run);
    BSL_ERR_ClearError();
    run.callbacks.clientResult = HITLS_STATUS_OK;
    if (run.responses == NULL) {
        run.responses = CreateOcspRespArray();
        run.responseEntries = 1;
        ASSERT_TRUE(run.responses != NULL);
    }
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(StaplingPing(&run), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_SERVER_CALLBACK_TC003
 * @brief SEND/NULL and SKIP/non-NULL omit the response while leaving the application object usable.
 * @param version Protocol version: HITLS_VERSION_TLS12 or HITLS_VERSION_TLS13.
 * @param decision Provider return value: HITLS_STAPLING_SEND or HITLS_STAPLING_SKIP.
 * @param provide Provider output: 0 returns NULL; 1 returns the loaded application response.
 * @expect No wire response, no peer response and successful re-encoding after connection destruction.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_SERVER_CALLBACK_TC003(int version, int decision, int provide)
{
    StaplingRun run = {0};
    BSL_Buffer encoded = {0};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure the provider result and optional response pointer. */
    ASSERT_EQ(StaplingInitConfigs(&run, version, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
    run.callbacks.serverResult = decision;
    run.responseEnabledByCertIndex[0] = provide != 0;
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetStaplingOneCertCb(FRAME_GetTlsCtx(run.server),
        StaplingServerOcspResponseCallback, &run), HITLS_SUCCESS);

    /* 2. Complete the handshake and check that no response was delivered. */
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_TRUE(run.callbacks.serverCalls != 0);
    if (version == HITLS_VERSION_TLS12) {
        ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, NULL));
    } else {
        ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, NULL, 0));
    }
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, NULL, 0));
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));

    /* 3. Free the links and confirm the application response remains usable. */
    StaplingReleaseLinks(&run);
    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0], &encoded),
              HITLS_PKI_SUCCESS);
    ASSERT_TRUE(encoded.data != NULL && encoded.dataLen != 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(encoded.data);
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_SERVER_CALLBACK_TC005
 * @brief Provider ERROR and unknown return values are fatal in both TLS versions.
 * @param version Protocol version: HITLS_VERSION_TLS12 or HITLS_VERSION_TLS13.
 * @param decision Provider return value: HITLS_STAPLING_ERROR or the invalid value 99.
 * @expect HITLS_INTERNAL_EXCEPTION and fatal internal_error from the server.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_SERVER_CALLBACK_TC005(int version, int decision)
{
    StaplingRun run = {0};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure the provider to return an error or unknown value. */
    ASSERT_EQ(StaplingInitConfigs(&run, version, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    run.callbacks.serverResult = decision;

    /* 2. Trigger the provider and check the first failing handshake return. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    if (version == HITLS_VERSION_TLS13) {
        ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, false, TRY_SEND_CERTIFICATE), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Accept(FRAME_GetTlsCtx(run.server)), HITLS_INTERNAL_EXCEPTION);
    } else {
        ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_INTERNAL_EXCEPTION);
    }

    /* 3. Check one provider call and fatal internal_error. */
    ASSERT_EQ(run.callbacks.serverCalls, 1);
    ASSERT_EQ(run.serverAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.serverAlert[1], ALERT_INTERNAL_ERROR);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

#define STAPLING_VECTOR_PATH "../testdata/cert/ocsp/c06-stapling-"

/**
 * @brief Configure a single-certificate server chain and the client's issuer trust.
 * @param run Test context with certificate configurations loaded.
 */
static int32_t StaplingSingleCertificate(StaplingRun *run)
{
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_Cert *issuer = NULL;
    int32_t ret = HITLS_INTERNAL_EXCEPTION;
    store = HITLS_X509_StoreCtxNew();
    if (store == NULL) {
        return HITLS_MEMALLOC_FAIL;
    }
    ret = HITLS_CFG_SetChainStore(run->serverConfig, (HITLS_CERT_Store *)store, true);
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, STAPLING_CERTS_PATH "inter.der", &issuer);
        if (ret == HITLS_PKI_SUCCESS) {
            ret = HITLS_CFG_AddCertToStore(run->clientConfig, (HITLS_CERT_X509 *)issuer, TLS_CERT_STORE_TYPE_DEFAULT,
                                           true);
        }
    }
    HITLS_X509_CertFree(issuer);
    HITLS_X509_StoreCtxFree(store);
    return ret;
}

/**
 * @test SDV_TLS_OCSP_STAPLING_MATCH_CERT_ID_TC001
 * @brief Supply prepared signed responses with matching or deliberately different CertID fields.
 * @param version Protocol version: HITLS_VERSION_TLS12 or HITLS_VERSION_TLS13.
 * @param response Path to the DER OCSP response file.
 * @param serverCert Replacement server certificate PEM path; an empty string keeps the default certificate.
 * @param expectStapledResponse 1 expects delivery; 0 expects omission.
 * @expect Wire delivery agrees with the data row; delivered DER remains unchanged.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_MATCH_CERT_ID_TC001(int version, char *response, char *serverCert,
    int expectStapledResponse)
{
    StaplingRun run = {0};
    const char *serverCertFile = serverCert[0] == '\0' ? STAPLING_CERTS_PATH "server.der" : serverCert;
    int32_t serverCertFormat = serverCert[0] == '\0' ? TLS_PARSE_FORMAT_ASN1 : TLS_PARSE_FORMAT_PEM;
    BSL_Buffer expectedResponseDer = {0};
    uint32_t expectedSlotCount = expectStapledResponse != 0 ? 1 : 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Load the response and optional certificate for the CertID comparison. */
    ASSERT_EQ(StaplingInitConfigs(&run, version, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, serverCertFile, serverCertFormat,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    int64_t verifyTime = 1793534400; /* 2026-11-01 12:00:00 UTC */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(
        (HITLS_X509_StoreCtx *)HITLS_CFG_GetCertStore(run.clientConfig),
        HITLS_X509_STORECTX_SET_TIME, &verifyTime, sizeof(verifyTime)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, response), HITLS_SUCCESS);

    if (expectedSlotCount != 0) {
        ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0], &expectedResponseDer),
            0);
    }

    /* 2. Complete the handshake and check response delivery and cleanup. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    if (version == HITLS_VERSION_TLS12) {
        ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, expectedSlotCount == 0 ? NULL : &expectedResponseDer));
    } else {
        ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, &expectedResponseDer, expectedSlotCount));
    }
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, expectedSlotCount));
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    if (version == HITLS_VERSION_TLS12 && expectStapledResponse != 0) {
        ASSERT_TRUE(run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest.exState != MISSING_FIELD);
    } else {
        ASSERT_TRUE(run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest.exState == MISSING_FIELD);
    }
    ASSERT_EQ(run.callbacks.responseSlotCount, expectedSlotCount);
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_SEND_STATUS_TC002
 * @brief Pack a real response at an exact default handshake-buffer boundary.
 * @param version Protocol version: HITLS_VERSION_TLS12 or HITLS_VERSION_TLS13.
 * @param response Path to the DER OCSP response file.
 * @param responseLength Expected re-encoded OCSP response length in bytes.
 * @param messageLength Expected total handshake message length, including its header; 0 skips this length check.
 * @param hsResult Expected handshake result; packing errors are checked on the first server HITLS_Accept call.
 * @expect The server packs the expected message length or returns the expected packing error.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_SEND_STATUS_TC002(int version, char *response, int responseLength, int messageLength,
                                             int hsResult)
{
    StaplingRun run = {0};
    BSL_Buffer encoded = {0};
    BSL_Buffer certificate = {0};
    HITLS_X509_Cert *ee = NULL;
    uint32_t message = version == HITLS_VERSION_TLS12 ? CERTIFICATION_STATUS : CERTIFICATE;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Encode the supplied response and check its exact DER length. */
    ASSERT_EQ(StaplingInitConfigs(&run, version, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, response), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0], &encoded), 0);
    ASSERT_EQ(encoded.dataLen, responseLength);

    /* 2. Account for the certificate and handshake headers at the buffer boundary. */
    if (version == HITLS_VERSION_TLS13) {
        ASSERT_EQ(StaplingSingleCertificate(&run), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, STAPLING_CERTS_PATH "server.der", &ee), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, ee, &certificate), HITLS_PKI_SUCCESS);
        if (messageLength != 0) {
            // 21: head:4,cert_req_ctx:1,cert_list:3,cert_data:3,certEntry:2,status_req_type:2,
            //     status_req_content_len:2:status_type:1, ocsp_reqp_len:3
            ASSERT_EQ(certificate.dataLen + encoded.dataLen + 21, messageLength);
        }
    } else {
        ASSERT_EQ(encoded.dataLen + 8, messageLength); // 8: head-4, status_type:1, ocsp_reqp_len:3
    }

    /* 3. Drive the successful handshake or stop at the first packing failure. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    if (hsResult == HITLS_SUCCESS) {
        ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    } else {
        ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, false,
            version == HITLS_VERSION_TLS12 ? TRY_SEND_CERTIFICATE_STATUS : TRY_SEND_CERTIFICATE), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Accept(FRAME_GetTlsCtx(run.server)), hsResult);
    }

    /* 4. Check complete message length or fatal internal_error after packing failure. */
    if (hsResult == HITLS_SUCCESS) {
        ASSERT_TRUE(run.messages[message] != NULL);
        ASSERT_EQ(run.messages[message]->body.hsMsg.length.data + HS_MSG_HEADER_SIZE, messageLength);
    } else {
        ASSERT_EQ(run.messageCount[message], 0);
        ASSERT_EQ(run.serverAlert[0], ALERT_LEVEL_FATAL);
        ASSERT_EQ(run.serverAlert[1], ALERT_INTERNAL_ERROR);
    }
EXIT:
    HITLS_X509_CertFree(ee);
    BSL_SAL_FREE(encoded.data);
    BSL_SAL_FREE(certificate.data);
    StaplingFree(&run);
}
/* END_CASE */

static void StaplingKeyLog(HITLS_Ctx *ctx, const char *line)
{
    StaplingFinishedTrace *trace = g_staplingRun == NULL ? NULL : g_staplingRun->finished;
    char random[65] = {0};
    char secret[97] = {0};
    unsigned int byte = 0;
    uint32_t i = 0;
    (void)ctx;
    if (trace == NULL || sscanf(line, "CLIENT_RANDOM %64s %96s", random, secret) != 2 ||
        strlen(secret) != 96) {
        return;
    }
    for (i = 0; i < sizeof(trace->master); i++) {
        if (sscanf(secret + i * 2, "%2x", &byte) != 1) {
            trace->masterLen = 0;
            return;
        }
        trace->master[i] = (uint8_t)byte;
    }
    trace->masterLen = sizeof(trace->master);
}

static bool StaplingHmac(const uint8_t *key, uint32_t keyLen, const uint8_t *a, uint32_t aLen, const uint8_t *b,
                         uint32_t bLen, uint8_t out[32])
{
    CRYPT_EAL_MacCtx *mac = NULL;
    uint32_t length = 32;
    bool good = false;
    mac = CRYPT_EAL_MacNewCtx(CRYPT_MAC_HMAC_SHA256);
    if (mac != NULL && CRYPT_EAL_MacInit(mac, key, keyLen) == CRYPT_SUCCESS &&
        CRYPT_EAL_MacUpdate(mac, a, aLen) == CRYPT_SUCCESS &&
        (bLen == 0 || CRYPT_EAL_MacUpdate(mac, b, bLen) == CRYPT_SUCCESS) &&
        CRYPT_EAL_MacFinal(mac, out, &length) == CRYPT_SUCCESS && length == 32) {
        good = true;
    }
    CRYPT_EAL_MacFreeCtx(mac);
    return good;
}

static bool StaplingFinished(StaplingRun *run, bool omitStatus, uint8_t result[12])
{
    CRYPT_EAL_MdCtx *md = NULL;
    StaplingFinishedTrace *trace = run->finished;
    uint32_t i = 0;
    uint32_t count = 0;
    const StaplingTranscriptItem *item = NULL;
    uint8_t hash[32] = {0};
    uint8_t seed[47] = "server finished";
    uint8_t a[32] = {0};
    uint8_t output[32] = {0};
    uint32_t hashLen = sizeof(hash);
    bool good = false;
    if (trace == NULL || trace->masterLen != 48) {
        return false;
    }
    count = trace->count;
    if (run->messages[FINISHED] != NULL) {
        if (count == 0 || trace->items[count - 1].type != FINISHED) {
            return false;
        }
        count--;
    }
    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    if (md == NULL || CRYPT_EAL_MdInit(md) != CRYPT_SUCCESS) {
        goto EXIT;
    }
    for (i = 0; i < count; i++) {
        item = &trace->items[i];
        if ((!omitStatus || item->type != CERTIFICATION_STATUS) &&
            CRYPT_EAL_MdUpdate(md, trace->transcript.data + item->offset, item->length) != CRYPT_SUCCESS) {
            goto EXIT;
        }
    }
    if (CRYPT_EAL_MdFinal(md, hash, &hashLen) != CRYPT_SUCCESS) {
        goto EXIT;
    }
    memcpy(seed + 15, hash, sizeof(hash));
    good = StaplingHmac(trace->master, trace->masterLen, seed, sizeof(seed), NULL, 0, a) &&
           StaplingHmac(trace->master, trace->masterLen, a, sizeof(a), seed, sizeof(seed), output);
    if (good) {
        memcpy(result, output, 12);
    }
EXIT:
    CRYPT_EAL_MdFreeCtx(md);
    return good;
}

static void StaplingOmitStatusFinished(TLS_Ctx *ctx, uint8_t *data, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingRun *run = arg;
    uint8_t finished[12] = {0};
    (void)capacity;
    if (ctx != FRAME_GetTlsCtx(run->server)) {
        return;
    }
    ASSERT_EQ(*len, 16);
    ASSERT_EQ(data[0], FINISHED);
    ASSERT_TRUE(StaplingFinished(run, true, finished));
    memcpy(data + 4, finished, sizeof(finished));
EXIT:
    return;
}

/**
 * @test SDV_TLS_OCSP_STAPLING_SERVER_CALLBACK_TC002
 * @brief SEND preserves callback arguments and response DER and authenticates CertificateStatus in Finished.
 * @param version Protocol version: HITLS_VERSION_TLS12 or HITLS_VERSION_TLS13.
 * @expect Identical wire response, independently calculated TLS 1.2 Finished and PING delivery.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_SERVER_CALLBACK_TC002(int version)
{
#ifndef HITLS_TLS_MAINTAIN_KEYLOG
    if (version == HITLS_VERSION_TLS12) {
        SKIP_TEST();
    }
#endif
    StaplingFinishedTrace finished = {0};
    StaplingRun run = {.finished = version == HITLS_VERSION_TLS12 ? &finished : NULL};
    BSL_Buffer expectedResponseDer = {0};
    StaplingRun inherited = {0};
    uint8_t expected[12] = {0};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure inherited callbacks and optional TLS 1.2 transcript capture. */
    ASSERT_EQ(StaplingInitConfigs(&run, version, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
    if (version == HITLS_VERSION_TLS12) {
        finished.transcript.data = BSL_SAL_Malloc(STAPLING_TRANSCRIPT_CAPACITY);
        ASSERT_TRUE(finished.transcript.data != NULL);
    }
#ifdef HITLS_TLS_MAINTAIN_KEYLOG
    if (version == HITLS_VERSION_TLS12) {
        ASSERT_EQ(HITLS_CFG_SetKeyLogCb(run.clientConfig, StaplingKeyLog), HITLS_SUCCESS);
    }
#endif
    ASSERT_EQ(HITLS_CFG_SetStatusCb(run.clientConfig, StaplingClientStatusCallback, &inherited), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetStaplingOneCertCb(run.serverConfig,
        StaplingServerOcspResponseCallback, &inherited), HITLS_SUCCESS);
    if (version == HITLS_VERSION_TLS13) {
        ASSERT_EQ(StaplingSingleCertificate(&run), HITLS_SUCCESS);
    }

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    /* 2. Override both connection callbacks and complete the handshake. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetStatusCb(FRAME_GetTlsCtx(run.client), StaplingClientStatusCallback, &run), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetStaplingOneCertCb(FRAME_GetTlsCtx(run.server),
        StaplingServerOcspResponseCallback, &run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check callback arguments, counts and unchanged response bytes. */
    if (version == HITLS_VERSION_TLS12) {
        ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, &expectedResponseDer));
    } else {
        ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, &expectedResponseDer, 1));
    }
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    ASSERT_EQ(run.callbacks.serverCalls, 1);
    ASSERT_EQ(inherited.callbacks.clientCalls, 0);
    ASSERT_EQ(inherited.callbacks.serverCalls, 0);

    /* 4. Independently verify TLS 1.2 Finished includes CertificateStatus. */
    if (version == HITLS_VERSION_TLS12) {
        ASSERT_TRUE(StaplingFinished(&run, false, expected));
        ASSERT_TRUE(run.messages[FINISHED] != NULL);
        ASSERT_EQ(run.messages[FINISHED]->body.hsMsg.length.data + HS_MSG_HEADER_SIZE, 16);
        ASSERT_EQ(run.messages[FINISHED]->body.hsMsg.body.finished.verifyData.size, sizeof(expected));
        ASSERT_TRUE(memcmp(expected, run.messages[FINISHED]->body.hsMsg.body.finished.verifyData.data,
                           sizeof(expected)) == 0);
    }

    /* 5. Check response cleanup and application data exchange. */
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(StaplingPing(&run), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_VERIFY_FINISHED_TC001
 * @brief Send a Finished computed from a transcript omitting only CertificateStatus.
 * @expect Finished verification fails with decrypt_error and subsequent reads/writes remain blocked.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_VERIFY_FINISHED_TC001(void)
{
#ifndef HITLS_TLS_MAINTAIN_KEYLOG
    SKIP_TEST();
#else
    StaplingFinishedTrace finished = {0};
    StaplingRun run = {.finished = &finished};
    RecWrapper wrapper = {TRY_SEND_FINISH, REC_TYPE_HANDSHAKE, false, &run, StaplingOmitStatusFinished};
    uint8_t data[4] = {'P', 'I', 'N', 'G'};
    uint32_t length = 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Capture the TLS 1.2 transcript and master secret. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
    finished.transcript.data = BSL_SAL_Malloc(STAPLING_TRANSCRIPT_CAPACITY);
    ASSERT_TRUE(finished.transcript.data != NULL);
    ASSERT_EQ(HITLS_CFG_SetKeyLogCb(run.clientConfig, StaplingKeyLog), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Replace Finished with a value computed without CertificateStatus. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT),
              HITLS_MSG_HANDLE_VERIFY_FINISHED_FAIL);

    /* 3. Check decrypt_error and blocked application reads and writes. */
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 1);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_DECRYPT_ERROR);
    ASSERT_EQ(HITLS_Write(FRAME_GetTlsCtx(run.client), data, sizeof(data), &length), HITLS_CM_LINK_FATAL_ALERTED);
    ASSERT_EQ(length, 0);
    ASSERT_EQ(HITLS_Read(FRAME_GetTlsCtx(run.client), data, sizeof(data), &length), HITLS_CM_LINK_FATAL_ALERTED);
    ASSERT_EQ(length, 0);
EXIT:
    StaplingFree(&run);
#endif
}
/* END_CASE */

static void StaplingResetTrace(StaplingRun *run)
{
    uint32_t i = 0;
    StaplingFreeMessages(run);
    memset(run->messageCount, 0, sizeof(run->messageCount));
    for (i = 0; i < STAPLING_MAX_CHAIN; i++) {
        BSL_SAL_FREE(run->received[i].data);
        run->received[i].dataLen = 0;
        run->callbacks.callbackVisitedByCertIndex[i] = false;
    }
    if (run->order != NULL) {
        run->order->count = 0;
    }
    run->callbacks.clientCalls = 0;
    run->callbacks.serverCalls = 0;
    run->callbacks.responseSlotCount = 0;
    if (run->finished != NULL) {
        run->finished->transcript.dataLen = 0;
        run->finished->count = 0;
    }
    memset(run->clientAlert, 0, sizeof(run->clientAlert));
    memset(run->serverAlert, 0, sizeof(run->serverAlert));
}

/**
 * @test SDV_TLS_OCSP_STAPLING_SESSION_RESUME_TC001
 * @brief Resume a session or force a full-handshake fallback with a fresh server configuration.
 * @param version Protocol version: HITLS_VERSION_TLS12 or HITLS_VERSION_TLS13.
 * @param request Client OCSP request setting for the second connection: -1 disables it; 1 requests OCSP.
 * @param reuse 1 retains the server session cache for resumption; 0 replaces it to force a full handshake.
 * @expect Session reuse, actual request, wire carrier, callback counts and response list agree.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_SESSION_RESUME_TC001(int version, int request, int reuse)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    uint32_t expectedSlotCount = reuse == 0 && request == 1 ? 1 : 0;
    HITLS_Session *session = NULL;
    uint16_t suite =
        version == HITLS_VERSION_TLS13 ? HITLS_AES_128_GCM_SHA256 : HITLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    bool actual = false;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Complete an initial handshake and save its session. */
    ASSERT_EQ(StaplingInitConfigs(&run, version, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_VECTOR_PATH "ra.resp.der"), HITLS_SUCCESS);
    if (version == HITLS_VERSION_TLS12) {
        ASSERT_EQ(EnableStatefulSessionResume(run.clientConfig), HITLS_SUCCESS);
        ASSERT_EQ(EnableStatefulSessionResume(run.serverConfig), HITLS_SUCCESS);
    }
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    session = HITLS_GetDupSession(FRAME_GetTlsCtx(run.client));
    ASSERT_TRUE(session != NULL);
    StaplingReleaseLinks(&run);

    if (expectedSlotCount != 0) {
        ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
            &expectedResponseDer), HITLS_PKI_SUCCESS);
    }

    /* 2. Select the new request setting and retain or replace the server cache. */
    ASSERT_EQ(HITLS_CFG_SetStatusRequestType(run.clientConfig, request), HITLS_SUCCESS);
    if (reuse == 0) {
        HITLS_CFG_FreeConfig(run.serverConfig);
        run.serverConfig = version == HITLS_VERSION_TLS13 ? HITLS_CFG_NewTLS13Config() : HITLS_CFG_NewTLS12Config();
        ASSERT_TRUE(run.serverConfig != NULL);
        ASSERT_EQ(LoadStaplingCerts(run.serverConfig, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetCipherSuites(run.serverConfig, &suite, 1), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetStaplingOneCertCb(run.serverConfig, StaplingServerOcspResponseCallback, &run), 0);
    }

    /* 3. Reconnect with the saved session and observe actual resumption. */
    StaplingResetTrace(&run);
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetSession(FRAME_GetTlsCtx(run.client), session), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_IsSessionReused(FRAME_GetTlsCtx(run.client), &actual), HITLS_SUCCESS);

    /* 4. Check resumption, callbacks, wire responses and final cleanup. */
    ASSERT_TRUE(actual == (reuse != 0));
    ASSERT_EQ(run.callbacks.clientCalls, reuse == 0 && request == 1 ? 1 : 0);
    if (reuse != 0 || request != 1) {
        ASSERT_EQ(run.callbacks.serverCalls, 0);
    } else {
        ASSERT_TRUE(run.callbacks.serverCalls != 0);
    }
    if (request == 1) {
        ASSERT_TRUE(run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest.exState != MISSING_FIELD);
    } else {
        ASSERT_TRUE(run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest.exState == MISSING_FIELD);
    }
    if (reuse != 0) {
        ASSERT_EQ(run.messageCount[CERTIFICATE], 0);
    }
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    if (version == HITLS_VERSION_TLS12) {
        ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, expectedSlotCount == 0 ? NULL : &expectedResponseDer));
    } else {
        ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, &expectedResponseDer, expectedSlotCount));
    }
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, expectedSlotCount));
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    HITLS_SESS_Free(session);
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_RENEGOTIATE_TC002
 * @brief Renegotiate with explicit resumption policy, optional RSA certificate switch and resumed starting connection.
 * @param resumeSupport 1 allows resumption during renegotiation; 0 forces a full renegotiation.
 * @param switchCertificate 1 prefers an RSA suite while retaining ECDSA for resumption; 0 keeps the original suite.
 * @param startResumed 1 starts from a resumed connection; 0 starts from the initial full handshake.
 * @expect Only a full renegotiation provides a new response matching the final certificate.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_RENEGOTIATE_TC002(int resumeSupport, int switchCertificate, int startResumed)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    HITLS_Session *session = NULL;
    HITLS_CERT_OcspResp **previousResponses = NULL;
    uint16_t suites[] = {HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, HITLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256};
    bool reused = false;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Enable safe renegotiation, session caching and optional RSA credentials. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_VECTOR_PATH "ra.resp.der"), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRenegotiationSupport(run.clientConfig, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRenegotiationSupport(run.serverConfig, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientRenegotiateSupport(run.serverConfig, true), HITLS_SUCCESS);
    ASSERT_EQ(EnableStatefulSessionResume(run.clientConfig), HITLS_SUCCESS);
    ASSERT_EQ(EnableStatefulSessionResume(run.serverConfig), HITLS_SUCCESS);
    if (switchCertificate != 0) {
        ASSERT_EQ(LoadRsaStaplingCerts(run.serverConfig), HITLS_SUCCESS);
    }
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 2. Optionally start the scenario from a resumed connection. */
    if (startResumed != 0) {
        session = HITLS_GetDupSession(FRAME_GetTlsCtx(run.client));
        ASSERT_TRUE(session != NULL);
        StaplingReleaseLinks(&run);
        ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_SetSession(FRAME_GetTlsCtx(run.client), session), HITLS_SUCCESS);
        ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_IsSessionReused(FRAME_GetTlsCtx(run.client), &reused), HITLS_SUCCESS);
        ASSERT_TRUE(reused);
    }

    /* 3. Select the next response, resumption policy and certificate preference. */
    previousResponses = run.responses;
    run.responses = CreateOcspRespArrayFromFile(switchCertificate != 0 ? STAPLING_VECTOR_PATH "rsa.resp.der" :
                                                                               STAPLING_VECTOR_PATH "rb.resp.der");
    ASSERT_TRUE(run.responses != NULL);
    StaplingResetTrace(&run);
    ASSERT_EQ(HITLS_SetResumptionOnRenegoSupport(FRAME_GetTlsCtx(run.client), resumeSupport != 0), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetResumptionOnRenegoSupport(FRAME_GetTlsCtx(run.server), resumeSupport != 0), HITLS_SUCCESS);
    if (switchCertificate != 0) {
        ASSERT_EQ(HITLS_SetCipherSuites(FRAME_GetTlsCtx(run.client), suites, sizeof(suites) / sizeof(suites[0])), 0);
        ASSERT_EQ(HITLS_SetCipherSuites(FRAME_GetTlsCtx(run.server), suites, sizeof(suites) / sizeof(suites[0])), 0);
    }

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    /* 4. Run renegotiation through the public TLS interfaces. */
    ASSERT_EQ(HITLS_Renegotiate(FRAME_GetTlsCtx(run.client)), HITLS_SUCCESS);
    ASSERT_EQ(DriveRenegotiationToComplete(run.client, run.server), HITLS_SUCCESS);

    /* 5. Check client notification and response delivery against actual resumption. */
    ASSERT_EQ(HITLS_IsSessionReused(FRAME_GetTlsCtx(run.client), &reused), HITLS_SUCCESS);
    if (resumeSupport == 0) {
        ASSERT_TRUE(!reused);
    }
    ASSERT_EQ(run.callbacks.clientCalls, reused ? 0 : 1);
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, reused ? 0 : 1));
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    HITLS_SESS_Free(session);
    StaplingFree(&run);
    FreeOcspRespArray(previousResponses);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_RENEGOTIATE_TC001
 * @brief Query R-A during the handshake, verify cleanup, then receive R-B during renegotiation.
 * @expect Stable R-A bytes before renegotiation and distinct R-B bytes afterwards.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_RENEGOTIATE_TC001(void)
{
    StaplingRun run = {0};
    BSL_Buffer initialResponseDer = {0};
    BSL_Buffer renegotiatedResponseDer = {0};
    BSL_Buffer before = {0};
    BSL_Buffer after = {0};
    HITLS_CERT_OcspResp **previousResponses = NULL;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Enable renegotiation and stop the first handshake before Finished. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_VECTOR_PATH "ra.resp.der"), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRenegotiationSupport(run.clientConfig, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRenegotiationSupport(run.serverConfig, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientRenegotiateSupport(run.serverConfig, true), HITLS_SUCCESS);
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, TRY_RECV_FINISH), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0], &initialResponseDer), 0);

    /* 2. Query R-A twice, then complete the handshake and check list cleanup. */
    ASSERT_TRUE(StaplingCheckClientOcspResponseList(FRAME_GetTlsCtx(run.client), &initialResponseDer, 1));
    ASSERT_TRUE(StaplingCheckClientOcspResponseList(FRAME_GetTlsCtx(run.client), &initialResponseDer, 1));
    ASSERT_TRUE(StaplingCopy(&before, run.received[0].data, run.received[0].dataLen));
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));

    /* 3. Load R-B and force a full renegotiation. */
    previousResponses = run.responses;
    run.responses = CreateOcspRespArrayFromFile(STAPLING_VECTOR_PATH "rb.resp.der");
    ASSERT_TRUE(run.responses != NULL);
    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &renegotiatedResponseDer), HITLS_PKI_SUCCESS);
    StaplingResetTrace(&run);
    ASSERT_EQ(HITLS_SetResumptionOnRenegoSupport(FRAME_GetTlsCtx(run.client), false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetResumptionOnRenegoSupport(FRAME_GetTlsCtx(run.server), false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Renegotiate(FRAME_GetTlsCtx(run.client)), HITLS_SUCCESS);
    ASSERT_EQ(DriveRenegotiationToComplete(run.client, run.server), HITLS_SUCCESS);

    /* 4. Check the new callback snapshot differs from R-A and matches wire bytes. */
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_TRUE(StaplingCopy(&after, run.received[0].data, run.received[0].dataLen));
    ASSERT_TRUE(!StaplingEqual(&before, &after));
    ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, &renegotiatedResponseDer));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &renegotiatedResponseDer, 1));
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(renegotiatedResponseDer.data);
    BSL_SAL_FREE(initialResponseDer.data);
    BSL_SAL_FREE(before.data);
    BSL_SAL_FREE(after.data);
    StaplingFree(&run);
    FreeOcspRespArray(previousResponses);
}
/* END_CASE */

static void MutateClientHelloStatusRequestV2(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CLIENT_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x11, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CLIENT_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.clientHello.extensions;
    for (item = msg.body.hsMsg.body.clientHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CLIENT_HELLO_STATUS_REQUEST_V2_TC001
 * @brief TLS1.3 ClientHello: v2 only, empty body.
 * @expect Ignore malformed/v2 requests, honor v1 requests and reject duplicate v1 extensions.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CLIENT_HELLO_STATUS_REQUEST_V2_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CLIENT_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateClientHelloStatusRequestV2};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare the protocol version and server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_DISABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject ClientHello extensions and drive the server receive path. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check delivery for accepted requests or the exact fatal rejection. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, NULL, 0));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, NULL, 0));
    ASSERT_EQ(run.callbacks.serverCalls, 0);
    ASSERT_TRUE(FRAME_FindExtension(
        run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.extensionItems, 17) == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateClientHelloStatusRequestV1AndV2(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CLIENT_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x00,
        0x01, 0xff
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CLIENT_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.clientHello.extensions;
    for (item = msg.body.hsMsg.body.clientHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CLIENT_HELLO_STATUS_REQUEST_V1_V2_TC001
 * @brief TLS1.3 ClientHello: v1 and v2 with FF body.
 * @expect Ignore malformed/v2 requests, honor v1 requests and reject duplicate v1 extensions.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CLIENT_HELLO_STATUS_REQUEST_V1_V2_TC001(void)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CLIENT_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateClientHelloStatusRequestV1AndV2};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare the protocol version and server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject ClientHello extensions and drive the server receive path. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check delivery for accepted requests or the exact fatal rejection. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(run.callbacks.serverCalls != 0);
    ASSERT_TRUE(FRAME_FindExtension(
        run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.extensionItems, 17) == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

static void MutateClientHelloStatusRequestV1(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CLIENT_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CLIENT_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.clientHello.extensions;
    for (item = msg.body.hsMsg.body.clientHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CLIENT_HELLO_STATUS_REQUEST_V1_TC001
 * @brief TLS1.3 ClientHello: v1 only.
 * @expect Ignore malformed/v2 requests, honor v1 requests and reject duplicate v1 extensions.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CLIENT_HELLO_STATUS_REQUEST_V1_TC001(void)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CLIENT_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateClientHelloStatusRequestV1};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare the protocol version and server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject ClientHello extensions and drive the server receive path. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check delivery for accepted requests or the exact fatal rejection. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(run.callbacks.serverCalls != 0);
    ASSERT_TRUE(FRAME_FindExtension(
        run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.extensionItems, 17) == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

static void MutateClientHelloStatusType(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS12, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CLIENT_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x05, 0x02, 0x00, 0x00, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CLIENT_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.clientHello.extensions;
    for (item = msg.body.hsMsg.body.clientHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CLIENT_HELLO_STATUS_TYPE_TC001
 * @brief TLS1.2 ClientHello: unsupported status type.
 * @expect Ignore malformed/v2 requests, honor v1 requests and reject duplicate v1 extensions.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CLIENT_HELLO_STATUS_TYPE_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CLIENT_HELLO, REC_TYPE_HANDSHAKE, false, &mutation, MutateClientHelloStatusType};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare the protocol version and server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject ClientHello extensions and drive the server receive path. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check delivery for accepted requests or the exact fatal rejection. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, NULL));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, NULL, 0));
    ASSERT_EQ(run.callbacks.serverCalls, 0);
    ASSERT_TRUE(FRAME_FindExtension(
        run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.extensionItems, 17) == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateClientHelloTruncatedStatusRequest(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS12, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CLIENT_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x02, 0x01, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CLIENT_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.clientHello.extensions;
    for (item = msg.body.hsMsg.body.clientHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CLIENT_HELLO_TRUNCATED_STATUS_REQUEST_TC001
 * @brief TLS1.2 ClientHello: truncated request body.
 * @expect Reject the truncated request with HITLS_PARSE_INVALID_MSG_LEN and fatal decode_error.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CLIENT_HELLO_TRUNCATED_STATUS_REQUEST_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CLIENT_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateClientHelloTruncatedStatusRequest};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare the protocol version and server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject ClientHello extensions and drive the server receive path. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_PARSE_INVALID_MSG_LEN);

    /* 3. Check the fatal alert and absence of an acknowledgment or response. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.serverAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.serverAlert[1], ALERT_DECODE_ERROR);
    ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, NULL));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, NULL, 0));
    ASSERT_EQ(run.callbacks.serverCalls, 0);
    ASSERT_TRUE(run.messages[SERVER_HELLO] == NULL);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void MutateClientHelloResponderIdList(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS12, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CLIENT_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    /* Nonempty responder_id_list with a DER byKey ResponderID. */
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x1f, 0x01, 0x00, 0x1a, 0x00, 0x18, 0xa2, 0x16, 0x04,
        0x14, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
        0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CLIENT_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.clientHello.extensions;
    for (item = msg.body.hsMsg.body.clientHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CLIENT_HELLO_RESPONDER_ID_LIST_TC001
 * @brief TLS1.2 ClientHello: valid DER byKey ResponderID list.
 * @expect Accept the nonempty ResponderID list and deliver the matching OCSP response.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CLIENT_HELLO_RESPONDER_ID_LIST_TC001(void)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CLIENT_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateClientHelloResponderIdList};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare the protocol version and server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject ClientHello extensions and drive the server receive path. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check delivery for accepted requests or the exact fatal rejection. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, &expectedResponseDer));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(run.callbacks.serverCalls != 0);
    ASSERT_TRUE(FRAME_FindExtension(
        run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.extensionItems, 17) == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

static void MutateClientHelloRequestExtensions(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS12, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CLIENT_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    /* Nonempty request_extensions with one DER Extension. */
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x14, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x30, 0x0d, 0x30,
        0x0b, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x04, 0x04, 0x61, 0x62, 0x63, 0x64
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CLIENT_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.clientHello.extensions;
    for (item = msg.body.hsMsg.body.clientHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CLIENT_HELLO_REQUEST_EXTENSIONS_TC001
 * @brief TLS1.2 ClientHello: valid nonempty request_extensions DER.
 * @expect Accept the nonempty request extensions and deliver the matching OCSP response.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_CLIENT_HELLO_REQUEST_EXTENSIONS_TC001(void)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CLIENT_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateClientHelloRequestExtensions};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare the protocol version and server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject ClientHello extensions and drive the server receive path. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check delivery for accepted requests or the exact fatal rejection. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, &expectedResponseDer));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(run.callbacks.serverCalls != 0);
    ASSERT_TRUE(FRAME_FindExtension(
        run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.extensionItems, 17) == NULL);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

static void MutateClientHelloDuplicateStatusRequest(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CLIENT_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00,
        0x05, 0x01, 0x00, 0x00, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CLIENT_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.clientHello.extensions;
    for (item = msg.body.hsMsg.body.clientHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CLIENT_HELLO_DUPLICATE_STATUS_REQUEST_TC001
 * @brief TLS1.3 ClientHello duplicate status_request.
 * @expect Ignore malformed/v2 requests, honor v1 requests and reject duplicate v1 extensions.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CLIENT_HELLO_DUPLICATE_STATUS_REQUEST_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_CLIENT_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        MutateClientHelloDuplicateStatusRequest};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare the protocol version and server response. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Inject ClientHello extensions and drive the server receive path. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_PARSE_DUPLICATE_EXTENDED_MSG);

    /* 3. Check delivery for accepted requests or the exact fatal rejection. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.serverAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.serverAlert[1], ALERT_ILLEGAL_PARAMETER);
    ASSERT_EQ(run.callbacks.serverCalls, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

typedef struct {
    uint8_t original;
    uint8_t replacement;
    BSL_Buffer body;
    bool applied;
    bool valid;
} StaplingMessageReplacement;

static void StaplingReplaceMessage(TLS_Ctx *ctx, uint8_t *data, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMessageReplacement *replacement = arg;
    uint32_t oldLength = *len;
    (void)ctx;
    if (replacement->applied || *len < 4 || data[0] != replacement->original) {
        return;
    }
    replacement->applied = true;
    replacement->valid = replacement->body.dataLen + 4 <= capacity;
    if (!replacement->valid) {
        return;
    }
    data[0] = replacement->replacement;
    BSL_Uint24ToByte(replacement->body.dataLen, data + 1);
    memcpy(data + 4, replacement->body.data, replacement->body.dataLen);
    *len = replacement->body.dataLen + 4;
    if (*len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_PARSE_STATUS_TC001
 * @brief Inject CertificateStatus without an acknowledgment, or into TLS 1.3 after Certificate.
 * @param version Protocol version: HITLS_VERSION_TLS12 or HITLS_VERSION_TLS13.
 * @param request Client OCSP request setting: -1 disables it; 1 requests OCSP.
 * @expect unexpected_message and an empty peer response list.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_PARSE_STATUS_TC001(int version, int request)
{
    StaplingRun run = {0};
    uint8_t body[] = {1, 0, 0, 5, 0x30, 3, 0x0a, 1, 3};
    StaplingMessageReplacement replacement = {
        .original = version == HITLS_VERSION_TLS12 ? SERVER_KEY_EXCHANGE : CERTIFICATE_VERIFY,
        .replacement = CERTIFICATION_STATUS, .body = {body, sizeof(body)}
    };
    RecWrapper wrapper = {
        version == HITLS_VERSION_TLS12 ? TRY_SEND_SERVER_KEY_EXCHANGE : TRY_SEND_CERTIFICATE_VERIFY,
        REC_TYPE_HANDSHAKE, false, &replacement, StaplingReplaceMessage
    };
    HITLS_CERT_OcspResp **list = NULL;
    uint32_t count = 99;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare a handshake without an OCSP acknowledgment. */
    ASSERT_EQ(StaplingInitConfigs(&run, version, request), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Replace the next server message with CertificateStatus. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_MSG_HANDLE_UNEXPECTED_MESSAGE);

    /* 3. Check unexpected_message, the fatal alert and an empty response list. */
    ASSERT_TRUE(replacement.applied && replacement.valid);
    ASSERT_TRUE(run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest.exState == MISSING_FIELD);
    if (request == 1) {
        ASSERT_TRUE(run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest.exState != MISSING_FIELD);
    } else {
        ASSERT_TRUE(run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest.exState == MISSING_FIELD);
    }
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_UNEXPECTED_MESSAGE);
    ASSERT_EQ(HITLS_GetPeerOcspResponseList(FRAME_GetTlsCtx(run.client), &list, &count), HITLS_SUCCESS);
    ASSERT_TRUE(list == NULL);
    ASSERT_EQ(count, 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void AddServerHelloAckBeforeServerKeyExchange(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS12, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = SERVER_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != SERVER_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.serverHello.extensions;
    for (item = msg.body.hsMsg.body.serverHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_ACK_BEFORE_SERVER_KEY_EXCHANGE_TC001
 * @brief TLS1.2 acknowledged but omitted CertificateStatus before SERVER_KEY_EXCHANGE.
 * @expect The configured key exchange/authentication sequence is accepted and the callback sees no response.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_ACK_BEFORE_SERVER_KEY_EXCHANGE_TC001(void)
{
    StaplingMessageOrder order = {0};
    StaplingRun run = {.order = &order};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_SERVER_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        AddServerHelloAckBeforeServerKeyExchange};
    uint32_t i = 0;
    uint32_t certificateIndex = 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure ECDHE_ECDSA with server authentication. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Acknowledge OCSP without sending CertificateStatus and finish the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the empty callback list and next legal server message. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 0);
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    ASSERT_EQ(run.callbacks.responseSlotCount, 0);
    for (i = 0; i < order.count; i++) {
        if (order.messages[i] == CERTIFICATE) {
            certificateIndex = i;
            break;
        }
    }
    ASSERT_TRUE(certificateIndex + 1 < order.count);
    ASSERT_EQ(order.messages[certificateIndex + 1], SERVER_KEY_EXCHANGE);
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void AddServerHelloAckBeforeCertificateRequest(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS12, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = SERVER_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != SERVER_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.serverHello.extensions;
    for (item = msg.body.hsMsg.body.serverHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_ACK_BEFORE_CERTIFICATE_REQUEST_TC001
 * @brief TLS1.2 acknowledged but omitted CertificateStatus before CERTIFICATE_REQUEST.
 * @expect The configured key exchange/authentication sequence is accepted and the callback sees no response.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_ACK_BEFORE_CERTIFICATE_REQUEST_TC001(void)
{
    StaplingMessageOrder order = {0};
    StaplingRun run = {.order = &order};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_SERVER_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        AddServerHelloAckBeforeCertificateRequest};
    uint16_t suite = HITLS_RSA_WITH_AES_128_GCM_SHA256;
    uint32_t i = 0;
    uint32_t certificateIndex = 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure RSA key exchange and require a client certificate. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "rsa_server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "rsa_server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCipherSuites(run.clientConfig, &suite, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCipherSuites(run.serverConfig, &suite, 1), HITLS_SUCCESS);
    ASSERT_EQ(LoadStaplingClientCerts(run.clientConfig, run.serverConfig), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(run.serverConfig, true), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Acknowledge OCSP without sending CertificateStatus and finish the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the empty callback list and next legal server message. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 0);
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    ASSERT_EQ(run.callbacks.responseSlotCount, 0);
    for (i = 0; i < order.count; i++) {
        if (order.messages[i] == CERTIFICATE) {
            certificateIndex = i;
            break;
        }
    }
    ASSERT_TRUE(certificateIndex + 1 < order.count);
    ASSERT_EQ(order.messages[certificateIndex + 1], CERTIFICATE_REQUEST);
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void AddServerHelloAckBeforeServerHelloDone(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS12, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = SERVER_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != SERVER_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.serverHello.extensions;
    for (item = msg.body.hsMsg.body.serverHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_ACK_BEFORE_SERVER_HELLO_DONE_TC001
 * @brief TLS1.2 acknowledged but omitted CertificateStatus before SERVER_HELLO_DONE.
 * @expect The configured key exchange/authentication sequence is accepted and the callback sees no response.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_ACK_BEFORE_SERVER_HELLO_DONE_TC001(void)
{
    StaplingMessageOrder order = {0};
    StaplingRun run = {.order = &order};
    StaplingMutationResult mutation = {0};
    RecWrapper wrapper = {TRY_SEND_SERVER_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        AddServerHelloAckBeforeServerHelloDone};
    uint16_t suite = HITLS_RSA_WITH_AES_128_GCM_SHA256;
    uint32_t i = 0;
    uint32_t certificateIndex = 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure RSA key exchange with server authentication. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "rsa_server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "rsa_server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCipherSuites(run.clientConfig, &suite, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCipherSuites(run.serverConfig, &suite, 1), HITLS_SUCCESS);

    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);

    /* 2. Acknowledge OCSP without sending CertificateStatus and finish the handshake. */
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the empty callback list and next legal server message. */
    ASSERT_TRUE(mutation.applied && mutation.valid);
    ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 0);
    ASSERT_EQ(run.callbacks.clientCalls, 1);
    ASSERT_EQ(run.callbacks.responseSlotCount, 0);
    for (i = 0; i < order.count; i++) {
        if (order.messages[i] == CERTIFICATE) {
            certificateIndex = i;
            break;
        }
    }
    ASSERT_TRUE(certificateIndex + 1 < order.count);
    ASSERT_EQ(order.messages[certificateIndex + 1], SERVER_HELLO_DONE);
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

static void AddServerHelloAckBeforeUnexpectedFinished(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS12, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = SERVER_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    const uint8_t replacement[] = {
        0x00, 0x05, 0x00, 0x00
    };
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != SERVER_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.serverHello.extensions;
    for (item = msg.body.hsMsg.body.serverHello.extensionItems; item != NULL; item = item->next) {
        if (item->type == HS_EX_TYPE_STATUS_REQUEST) {
            continue;
        }
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        BSL_Uint16ToByte(item->type, extensions + size);
        BSL_Uint16ToByte(item->data.size, extensions + size + 2);
        if (item->data.size != 0) {
            memcpy(extensions + size + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    if (sizeof(replacement) > sizeof(extensions) - size) {
        goto EXIT;
    }
    memcpy(extensions + size, replacement, sizeof(replacement));
    size += sizeof(replacement);
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

static void ReplaceServerKeyExchangeWithFinished(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    const uint8_t finished[12] = {0};
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != SERVER_KEY_EXCHANGE) {
        goto EXIT;
    }
    mutation->applied = true;
    mutation->valid = sizeof(finished) + HS_MSG_HEADER_SIZE <= capacity;
    if (mutation->valid) {
        p[0] = FINISHED;
        BSL_Uint24ToByte(sizeof(finished), p + 1);
        memcpy(p + HS_MSG_HEADER_SIZE, finished, sizeof(finished));
        *len = HS_MSG_HEADER_SIZE + sizeof(finished);
    }
EXIT:
    STUB_RESTORE(REC_Write);
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_ACK_RECEIVE_FINISHED_TC001
 * @brief Add a ServerHello OCSP acknowledgment, then replace ServerKeyExchange with Finished.
 * @expect The public client handshake returns unexpected_message with a fatal alert.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_MUTATE_SERVER_HELLO_ACK_RECEIVE_FINISHED_TC001(void)
{
    StaplingRun run = {0};
    StaplingMutationResult mutation = {0};
    RecWrapper helloWrapper = {TRY_SEND_SERVER_HELLO, REC_TYPE_HANDSHAKE, false, &mutation,
        AddServerHelloAckBeforeUnexpectedFinished};
    StaplingMutationResult replacement = {0};
    RecWrapper wrapper = {TRY_RECV_CERTIFICATE_STATUS, REC_TYPE_HANDSHAKE, true, &replacement,
        ReplaceServerKeyExchangeWithFinished};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Acknowledge OCSP and stop the client while waiting for CertificateStatus. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    RegisterWrapper(helloWrapper);
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, TRY_RECV_CERTIFICATE_STATUS), HITLS_SUCCESS);

    /* 2. Replace the next received message with Finished and resume the client. */
    ClearWrapper();
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_MSG_HANDLE_UNEXPECTED_MESSAGE);

    /* 3. Check unexpected_message and the fatal client alert. */
    ASSERT_TRUE(replacement.applied && replacement.valid);
    ASSERT_EQ(run.clientAlert[0], ALERT_LEVEL_FATAL);
    ASSERT_EQ(run.clientAlert[1], ALERT_UNEXPECTED_MESSAGE);
EXIT:
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_HRR_TC001
 * @brief Staple an OCSP response during a TLS 1.3 handshake with HelloRetryRequest.
 * @expect The handshake succeeds through HRR and delivers the expected response DER.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_HRR_TC001(void)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    uint16_t clientGroups[] = {HITLS_EC_GROUP_CURVE25519, HITLS_EC_GROUP_SECP256R1};
    uint16_t serverGroups[] = {HITLS_EC_GROUP_SECP256R1};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure disjoint initial key shares to force HelloRetryRequest. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMiddleBoxCompat(run.clientConfig, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMiddleBoxCompat(run.serverConfig, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetGroups(run.clientConfig, clientGroups, 2), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetGroups(run.serverConfig, serverGroups, 1), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    /* 2. Complete the handshake through HelloRetryRequest. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the HRR exchange, callback arguments and response delivery. */
    ASSERT_EQ(run.messageCount[CLIENT_HELLO], 2);
    ASSERT_EQ(run.messageCount[SERVER_HELLO], 2);
    ASSERT_TRUE(run.callbacks.serverCalls != 0);
    ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_SELECT_SERVER_CERT_TC001
 * @brief Select RSA after loading both certificate types and reuse the one callback result for acknowledgment/delivery.
 * @expect The callback receives the final RSA EE certificate at index zero exactly once.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_SELECT_SERVER_CERT_TC001(void)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    uint16_t suite = HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    const FRAME_HsExtArray8 *statusRequest = NULL;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Load RSA and ECDSA credentials with a response for the RSA certificate. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "rsa_ee_ocsp.der"), HITLS_SUCCESS);
    ASSERT_EQ(LoadRsaStaplingCerts(run.serverConfig), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    /* 2. Select an RSA suite and complete the handshake. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetCipherSuites(FRAME_GetTlsCtx(run.client), &suite, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetCipherSuites(FRAME_GetTlsCtx(run.server), &suite, 1), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the final certificate, one provider call and the cached response. */
    ASSERT_TRUE(run.messages[SERVER_HELLO] != NULL);
    statusRequest = &run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest;
    ASSERT_EQ(run.callbacks.serverCalls, 1);
    ASSERT_TRUE(run.callbacks.callbackVisitedByCertIndex[0]);
    ASSERT_TRUE(!run.callbacks.callbackVisitedByCertIndex[1]);
    ASSERT_TRUE(!run.callbacks.callbackVisitedByCertIndex[2]);
    ASSERT_TRUE(!run.callbacks.callbackVisitedByCertIndex[3]);
    ASSERT_EQ(statusRequest->exState, INITIAL_FIELD);
    ASSERT_EQ(statusRequest->exData.size, 0);
    ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, &expectedResponseDer));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

static int32_t StaplingAddChainFile(HITLS_Config *config, const char *file, int32_t format)
{
    HITLS_X509_Cert *cert = NULL;
    int32_t ret = HITLS_X509_CertParseFile(format, file, &cert);
    if (ret == HITLS_PKI_SUCCESS) {
        ret = HITLS_CFG_AddChainCert(config, (HITLS_CERT_X509 *)cert, true);
    }
    HITLS_X509_CertFree(cert);
    return ret;
}

/**
 * @brief Prepare a three-certificate chain and its OCSP responses.
 * @param run Test context owning the configurations and response array.
 */
static int32_t StaplingLongChain(StaplingRun *run)
{
    HITLS_CERT_OcspResp **responses = NULL;
    HITLS_CERT_OcspResp **one = NULL;
    const char *files[] = {STAPLING_VECTOR_PATH "ra.resp.der", STAPLING_VECTOR_PATH "inter-by-upper.resp.der",
                           STAPLING_VECTOR_PATH "upper.resp.der"};
    uint32_t i = 0;
    int32_t ret = HITLS_INVALID_INPUT;
    responses = BSL_SAL_Calloc(4, sizeof(*responses));
    if (responses == NULL) {
        return HITLS_MEMALLOC_FAIL;
    }
    for (i = 0; i < 3; i++) {
        one = CreateOcspRespArrayFromFile(files[i]);
        if (one == NULL) {
            goto EXIT;
        }
        responses[i] = one[0];
        BSL_SAL_FREE(one);
    }
    ret = HITLS_CFG_ClearChainCerts(run->serverConfig);
    if (ret == HITLS_SUCCESS) {
        ret = StaplingAddChainFile(run->serverConfig, "../testdata/cert/ocsp/c06-h2-interca-by-h1.cert.pem",
                                   BSL_FORMAT_PEM);
    }
    if (ret == HITLS_SUCCESS) {
        ret = StaplingAddChainFile(run->serverConfig, "../testdata/cert/ocsp/c06-h1-interca-by-h0.cert.pem",
                                   BSL_FORMAT_PEM);
    }
    if (ret == HITLS_SUCCESS) {
        FreeOcspRespArray(run->responses);
        run->responses = responses;
        responses = NULL;
        run->responseEntries = 3;
    }
EXIT:
    FreeOcspRespArray(responses);
    return ret;
}

/**
 * @test SDV_TLS_OCSP_STAPLING_GET_PEER_RESP_TC003
 * @brief Preserve sparse CertificateEntry indices and differently sized responses in a three-certificate chain.
 * @param responseIndexMask Bit i selects CertificateEntry i, for indices 0 through 2.
 * @expect Exact wire/peer DER correspondence and uncompressed empty slots.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_GET_PEER_RESP_TC003(int responseIndexMask)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponses[3] = {0};
    uint32_t expectedSlotCount = 0;
    uint32_t certificateIndex = 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare a three-certificate chain and the selected sparse response slots. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLongChain(&run), HITLS_SUCCESS);
    for (certificateIndex = 0; certificateIndex < 3; certificateIndex++) {
        run.responseEnabledByCertIndex[certificateIndex] =
            ((uint32_t)responseIndexMask & (1u << certificateIndex)) != 0;
        if (!run.responseEnabledByCertIndex[certificateIndex]) {
            continue;
        }
        ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[certificateIndex],
            &expectedResponses[certificateIndex]), HITLS_PKI_SUCCESS);
        expectedSlotCount = certificateIndex + 1;
    }

    /* 2. Check the peer list before CertificateVerify, then finish the handshake. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, TRY_RECV_CERTIFICATE_VERIFY), HITLS_SUCCESS);
    ASSERT_TRUE(StaplingCheckClientOcspResponseList(
        FRAME_GetTlsCtx(run.client), expectedResponses, expectedSlotCount));
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check slot indices, wire DER and final list cleanup. */
    ASSERT_EQ(run.callbacks.responseSlotCount, expectedSlotCount);
    ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, expectedResponses, expectedSlotCount));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, expectedResponses, expectedSlotCount));
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    for (certificateIndex = 0; certificateIndex < 3; certificateIndex++) {
        BSL_SAL_FREE(expectedResponses[certificateIndex].data);
    }
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_PARSE_CERT_ENTRY_TC010
 * @brief Each non-root certificate carries exactly its own status_request extension.
 * @param includeRoot 0 sends only non-root certificates; 1 also includes the self-signed root.
 * @expect Per-entry duplicate tracking resets and the self-signed root is excluded from provider calls.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_PARSE_CERT_ENTRY_TC010(int includeRoot)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponses[2] = {0};
    const FrameCertItem *item = NULL;
    const FRAME_Extension *extension = NULL;
    uint32_t i = 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare two responses and optionally include a self-signed root. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    run.responses = CreateTwoOcspRespArray();
    ASSERT_TRUE(run.responses != NULL);
    run.responseEntries = 2;
    run.responseEnabledByCertIndex[0] = true;
    run.responseEnabledByCertIndex[1] = true;
    ASSERT_EQ(HITLS_CFG_ClearChainCerts(run.serverConfig), HITLS_SUCCESS);
    ASSERT_EQ(StaplingAddChainFile(run.serverConfig, STAPLING_CERTS_PATH "inter.der", BSL_FORMAT_ASN1), HITLS_SUCCESS);
    if (includeRoot != 0) {
        ASSERT_EQ(StaplingAddChainFile(run.serverConfig, STAPLING_CERTS_PATH "root.der", BSL_FORMAT_ASN1),
                  HITLS_SUCCESS);
    }

    for (i = 0; i < 2; i++) {
        ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[i],
            &expectedResponses[i]), HITLS_PKI_SUCCESS);
    }

    /* 2. Complete the TLS 1.3 handshake. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check one extension per non-root entry and no provider call for the root. */
    ASSERT_EQ(run.callbacks.serverCalls, 2);
    ASSERT_TRUE(run.callbacks.callbackVisitedByCertIndex[0]);
    ASSERT_TRUE(run.callbacks.callbackVisitedByCertIndex[1]);
    ASSERT_TRUE(!run.callbacks.callbackVisitedByCertIndex[2]);
    ASSERT_TRUE(!run.callbacks.callbackVisitedByCertIndex[3]);
    ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, expectedResponses, 2));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, expectedResponses, 2));
    item = run.messages[CERTIFICATE]->body.hsMsg.body.certificate.certItem;
    for (i = 0; i < (includeRoot != 0 ? 3u : 2u); i++) {
        ASSERT_TRUE(item != NULL);
        extension = FRAME_FindExtension(item->extensionItems, HS_EX_TYPE_STATUS_REQUEST);
        if (i < 2) {
            ASSERT_TRUE(extension != NULL);
            ASSERT_TRUE(FRAME_FindExtension(extension->next, HS_EX_TYPE_STATUS_REQUEST) == NULL);
        } else {
            ASSERT_TRUE(extension == NULL);
        }
        item = item->next;
    }
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    for (i = 0; i < 2; i++) {
        BSL_SAL_FREE(expectedResponses[i].data);
    }
    StaplingFree(&run);
}
/* END_CASE */

static uint32_t g_staplingBusyCalls = 0;
static uint32_t g_staplingCallsAtBusy = 0;
static uint32_t g_staplingBusyState = 0;

static int32_t StaplingBusyWrite(BSL_UIO *uio, const void *buf, uint32_t len, uint32_t *written)
{
    StaplingRun *run = g_staplingRun;
    uint32_t state = 0;
    if (run != NULL && g_staplingBusyCalls == 0 &&
        HITLS_GetHandShakeState(FRAME_GetTlsCtx(run->server), &state) == HITLS_SUCCESS &&
        state == TRY_SEND_CERTIFICATE) {
        g_staplingBusyCalls++;
        g_staplingCallsAtBusy = run->callbacks.serverCalls;
        g_staplingBusyState = state;
        *written = 0;
        return BSL_SUCCESS;
    }
    return FRAME_Write(uio, buf, len, written);
}

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_SEND_RETRY_TC001
 * @brief A custom public UIO reports a single blocked Certificate write.
 * @expect Accept reports IO_BUSY, then retries without invoking providers again.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_SEND_RETRY_TC001(void)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    BSL_UIO_Method *method = NULL;
    BSL_UIO *uio = NULL;
    FrameUioUserData *user = NULL;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare a custom UIO that blocks the first Certificate write. */
    g_staplingBusyCalls = 0;
    g_staplingCallsAtBusy = 0;
    g_staplingBusyState = 0;
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
    method = BSL_UIO_NewMethod();
    ASSERT_TRUE(method != NULL);
    ASSERT_EQ(BSL_UIO_SetMethodType(method, BSL_UIO_TCP), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(method, BSL_UIO_WRITE_CB, (void *)StaplingBusyWrite), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(method, BSL_UIO_READ_CB, (void *)FRAME_Read), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(method, BSL_UIO_CTRL_CB, (void *)FRAME_Ctrl), BSL_SUCCESS);
    uio = BSL_UIO_New(method);
    ASSERT_TRUE(uio != NULL);
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    user = BSL_UIO_GetUserData(HITLS_GetUio(FRAME_GetTlsCtx(run.server)));
    ASSERT_TRUE(user != NULL);
    ASSERT_EQ(BSL_UIO_SetUserData(uio, user), BSL_SUCCESS);
    BSL_UIO_SetInit(uio, true);
    ASSERT_EQ(HITLS_SetUio(FRAME_GetTlsCtx(run.server), uio), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    /* 2. Stop before Certificate, trigger IO_BUSY and record the provider count. */
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, false, TRY_SEND_CERTIFICATE), HITLS_SUCCESS);
    ASSERT_EQ(g_staplingBusyCalls, 0);
    ASSERT_EQ(HITLS_Accept(FRAME_GetTlsCtx(run.server)), HITLS_REC_NORMAL_IO_BUSY);
    ASSERT_EQ(g_staplingBusyCalls, 1);
    ASSERT_EQ(g_staplingBusyState, TRY_SEND_CERTIFICATE);
    ASSERT_TRUE(g_staplingCallsAtBusy != 0);

    /* 3. Retry the handshake and check delivery without another provider call. */
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(run.callbacks.serverCalls, g_staplingCallsAtBusy);
    ASSERT_EQ(run.messageCount[CERTIFICATE], 1);
    ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingReleaseLinks(&run);
    BSL_UIO_Free(uio);
    BSL_UIO_FreeMethod(method);
    StaplingFree(&run);
}
/* END_CASE */

typedef struct {
    BSL_Buffer certificates[3];
    BSL_Buffer responses[3];
    bool applied;
    bool valid;
} StaplingControlledChain;

static void StaplingReorderedChain(TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingControlledChain *chain = arg;
    uint32_t pos = 8;
    uint32_t i = 0;
    uint32_t size = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (chain->applied || *len < 8 || p[0] != CERTIFICATE) {
        return;
    }
    chain->applied = true;
    chain->valid = false;
    for (i = 0; i < 3; i++) {
        size = 3 + chain->certificates[i].dataLen + 2 + 8 + chain->responses[i].dataLen;
        if (size > capacity - pos) {
            return;
        }
        BSL_Uint24ToByte(chain->certificates[i].dataLen, p + pos);
        pos += 3;
        memcpy(p + pos, chain->certificates[i].data, chain->certificates[i].dataLen);
        pos += chain->certificates[i].dataLen;
        BSL_Uint16ToByte(8 + chain->responses[i].dataLen, p + pos);
        BSL_Uint16ToByte(HS_EX_TYPE_STATUS_REQUEST, p + pos + 2);
        BSL_Uint16ToByte(4 + chain->responses[i].dataLen, p + pos + 4);
        p[pos + 6] = 1;
        BSL_Uint24ToByte(chain->responses[i].dataLen, p + pos + 7);
        pos += 10;
        memcpy(p + pos, chain->responses[i].data, chain->responses[i].dataLen);
        pos += chain->responses[i].dataLen;
    }
    p[4] = 0;
    BSL_Uint24ToByte(pos - 8, p + 5);
    BSL_Uint24ToByte(pos - 4, p + 1);
    *len = pos;
    chain->valid = true;
    if (*len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

static int StaplingObserveVerifyChain(int32_t result, HITLS_CERT_StoreCtx *store)
{
    StaplingVerifyTrace *trace = g_staplingRun->verification;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_Cert *cert = NULL;
    uint32_t i = 0;
    trace->verified = result == HITLS_PKI_SUCCESS;
    if (HITLS_X509_StoreCtxCtrl((HITLS_X509_StoreCtx *)store, HITLS_X509_STORECTX_GET_CERT_CHAIN, &chain,
                                sizeof(chain)) != HITLS_PKI_SUCCESS ||
        chain == NULL) {
        trace->chainReadable = false;
        return result;
    }
    trace->chainReadable = true;
    cert = BSL_LIST_GET_FIRST(chain);
    while (cert != NULL && i < 3) {
        BSL_SAL_FREE(trace->verifiedChain[i].data);
        trace->verifiedChain[i].dataLen = 0;
        if (HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &trace->verifiedChain[i]) != HITLS_PKI_SUCCESS) {
            trace->chainReadable = false;
        }
        cert = BSL_LIST_GET_NEXT(chain);
        i++;
    }
    trace->verifiedChainCount = BSL_LIST_COUNT(chain);
    return result;
}

/**
 * @test SDV_TLS_OCSP_STAPLING_GET_PEER_RESP_TC004
 * @brief Deliver [EE,root,intermediate] and observe the independently built verification chain.
 * @expect Verification builds [EE,intermediate,root] while OCSP response indices retain wire order.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_GET_PEER_RESP_TC004(void)
{
    StaplingVerifyTrace verification = {0};
    StaplingRun run = {.verification = &verification};
    StaplingControlledChain chain = {0};
    HITLS_X509_Cert *cert = NULL;
    HITLS_CERT_OcspResp **one = NULL;
    RecWrapper wrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &chain, StaplingReorderedChain};
    const char *certs[] = {STAPLING_CERTS_PATH "server.der", STAPLING_CERTS_PATH "root.der",
                           STAPLING_CERTS_PATH "inter.der"};
    const char *responses[] = {STAPLING_VECTOR_PATH "ra.resp.der", STAPLING_VECTOR_PATH "root.resp.der",
                               STAPLING_VECTOR_PATH "inter.resp.der"};
    uint32_t i = 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Prepare wire-order certificates and their matching responses. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_VECTOR_PATH "ra.resp.der"), HITLS_SUCCESS);
    for (i = 0; i < 3; i++) {
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_ASN1, certs[i], &cert), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &chain.certificates[i]), HITLS_PKI_SUCCESS);
        HITLS_X509_CertFree(cert);
        cert = NULL;
        one = CreateOcspRespArrayFromFile(responses[i]);
        ASSERT_TRUE(one != NULL);
        ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)one[0], &chain.responses[i]),
                  HITLS_PKI_SUCCESS);
        FreeOcspRespArray(one);
        one = NULL;
    }

    /* 2. Inject the reordered chain and stop after certificate verification. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetVerifyCb(FRAME_GetTlsCtx(run.client), StaplingObserveVerifyChain), HITLS_SUCCESS);
    RegisterWrapper(wrapper);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, TRY_RECV_CERTIFICATE_VERIFY), HITLS_SUCCESS);

    /* 3. Compare rebuilt verification order with preserved OCSP wire indices. */
    ASSERT_TRUE(chain.applied && chain.valid);
    ASSERT_TRUE(verification.verified && verification.chainReadable);
    ASSERT_EQ(verification.verifiedChainCount, 3);
    ASSERT_TRUE(StaplingEqual(&verification.verifiedChain[0], &chain.certificates[0]));
    ASSERT_TRUE(StaplingEqual(&verification.verifiedChain[1], &chain.certificates[2]));
    ASSERT_TRUE(StaplingEqual(&verification.verifiedChain[2], &chain.certificates[1]));
    ASSERT_EQ(run.callbacks.responseSlotCount, 3);
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, chain.responses, 3));
    ASSERT_TRUE(StaplingCheckClientOcspResponseList(FRAME_GetTlsCtx(run.client), chain.responses, 3));

    /* 4. Complete the handshake after checking the borrowed peer list. */
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    HITLS_X509_CertFree(cert);
    FreeOcspRespArray(one);
    StaplingFree(&run);
    for (i = 0; i < 3; i++) {
        BSL_SAL_FREE(chain.certificates[i].data);
        BSL_SAL_FREE(chain.responses[i].data);
    }
}
/* END_CASE */

#ifdef HITLS_TLS_FEATURE_CUSTOM_EXTENSION
static int StaplingAddCompanion(const HITLS_Ctx *ctx, uint16_t type, uint32_t context, uint8_t **out, uint32_t *len,
                                HITLS_CERT_X509 *cert, uint32_t index, uint32_t *alert, void *arg)
{
    static uint8_t value = 0xa5;
    (void)ctx;
    (void)type;
    (void)context;
    (void)cert;
    (void)index;
    (void)alert;
    (void)arg;
    *out = &value;
    *len = 1;
    return HITLS_ADD_CUSTOM_EXTENSION_RET_PACK;
}

static int StaplingParseCompanion(const HITLS_Ctx *ctx, uint16_t type, uint32_t context, const uint8_t **in,
                                  uint32_t *len, HITLS_CERT_X509 *cert, uint32_t index, uint32_t *alert, void *arg)
{
    (void)ctx;
    (void)type;
    (void)context;
    (void)cert;
    (void)index;
    (void)alert;
    (void)arg;
    return *len == 1 && (*in)[0] == 0xa5 ? HITLS_SUCCESS : HITLS_INVALID_INPUT;
}

#endif

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_EXTENSION_ORDER_TC001
 * @brief Keep the original ClientHello and CertificateEntry extension order.
 * @expect Both orders negotiate TLS 1.3 and deliver identical OCSP bytes.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_EXTENSION_ORDER_TC001(void)
{
#ifndef HITLS_TLS_FEATURE_CUSTOM_EXTENSION
    SKIP_TEST();
#else
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    HITLS_CustomExtParams params = {
        .extType = 0xffa5, .context = HITLS_EX_TYPE_CLIENT_HELLO | HITLS_EX_TYPE_TLS1_3_CERTIFICATE,
        .addCb = StaplingAddCompanion, .parseCb = StaplingParseCompanion
    };
    const FrameCertItem *item = NULL;
    const FRAME_Extension *extension = NULL;
    uint16_t negotiated = 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Register a valid companion extension on both peers. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_AddCustomExtension(run.clientConfig, &params), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_AddCustomExtension(run.serverConfig, &params), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    /* 2. Complete the handshake and check both extensions and unchanged OCSP bytes. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetNegotiatedVersion(FRAME_GetTlsCtx(run.client), &negotiated), HITLS_SUCCESS);
    ASSERT_EQ(negotiated, HITLS_VERSION_TLS13);
    extension = FRAME_FindExtension(run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.extensionItems, 0xffa5);
    ASSERT_TRUE(extension != NULL);
    ASSERT_TRUE(FRAME_FindExtension(extension->next, 0xffa5) == NULL);
    ASSERT_EQ(extension->data.size, 1);
    ASSERT_EQ(extension->data.data[0], 0xa5);
    item = run.messages[CERTIFICATE]->body.hsMsg.body.certificate.certItem;
    ASSERT_TRUE(item != NULL);
    extension = FRAME_FindExtension(item->extensionItems, 0xffa5);
    ASSERT_TRUE(extension != NULL);
    ASSERT_TRUE(FRAME_FindExtension(extension->next, 0xffa5) == NULL);
    ASSERT_EQ(extension->data.size, 1);
    ASSERT_EQ(extension->data.data[0], 0xa5);
    ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
#endif
}
/* END_CASE */

#ifdef HITLS_TLS_FEATURE_CUSTOM_EXTENSION
static void ReverseClientHelloExtensions(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CLIENT_HELLO, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CLIENT_HELLO) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.clientHello.extensions;
    for (item = msg.body.hsMsg.body.clientHello.extensionItems; item != NULL; item = item->next) {
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        memmove(extensions + itemSize, extensions, size);
        BSL_Uint16ToByte(item->type, extensions);
        BSL_Uint16ToByte(item->data.size, extensions + 2);
        if (item->data.size != 0) {
            memcpy(extensions + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}

static void ReverseCertificateEntryExtensions(
    TLS_Ctx *ctx, uint8_t *p, uint32_t *len, uint32_t capacity, void *arg)
{
    StaplingMutationResult *mutation = arg;
    FRAME_Type type = {
        .versionType = HITLS_VERSION_TLS13, .recordType = REC_TYPE_HANDSHAKE,
        .handshakeType = CERTIFICATE, .transportType = BSL_UIO_TCP
    };
    FRAME_Msg msg = {0};
    FRAME_Array8 *raw = NULL;
    FRAME_Extension *item = NULL;
    uint8_t extensions[REC_MAX_PLAIN_LENGTH];
    uint32_t size = 0;
    uint32_t parsed = 0;
    uint32_t itemSize = 0;
    uint32_t oldLength = *len;
    (void)ctx;
    if (mutation->applied || *len < HS_MSG_HEADER_SIZE || p[0] != CERTIFICATE) {
        return;
    }
    mutation->applied = true;
    mutation->valid = false;
    msg.recType.data = REC_TYPE_HANDSHAKE;
    if (FRAME_ParseMsgBody(&type, p, *len, &msg, &parsed) != HITLS_SUCCESS || parsed != *len) {
        goto EXIT;
    }
    if (msg.body.hsMsg.body.certificate.certItem == NULL) {
        goto EXIT;
    }
    raw = &msg.body.hsMsg.body.certificate.certItem->extension;
    for (item = msg.body.hsMsg.body.certificate.certItem->extensionItems; item != NULL; item = item->next) {
        itemSize = 4 + item->data.size;
        if (itemSize > sizeof(extensions) - size) {
            goto EXIT;
        }
        memmove(extensions + itemSize, extensions, size);
        BSL_Uint16ToByte(item->type, extensions);
        BSL_Uint16ToByte(item->data.size, extensions + 2);
        if (item->data.size != 0) {
            memcpy(extensions + 4, item->data.data, item->data.size);
        }
        size += itemSize;
    }
    BSL_SAL_FREE(raw->data);
    raw->data = size == 0 ? NULL : BSL_SAL_Dump(extensions, size);
    raw->size = size;
    raw->state = ASSIGNED_FIELD;
    if (size != 0 && raw->data == NULL) {
        goto EXIT;
    }
    msg.body.hsMsg.body.certificate.certItem->extensionLen.data = size;
    mutation->valid = FRAME_PackRecordBody(&type, &msg, p, capacity, len) == HITLS_SUCCESS;
EXIT:
    FRAME_CleanMsg(&type, &msg);
    if (mutation->valid && *len != oldLength) {
        STUB_REPLACE(REC_Write, StaplingDeferRecord);
    }
}
#endif

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CLIENT_HELLO_CERTIFICATE_EXTENSION_ORDER_TC001
 * @brief Reverse ClientHello and CertificateEntry extensions with a valid companion extension.
 * @expect Both orders negotiate TLS 1.3 and deliver identical OCSP bytes.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS13_MUTATE_CLIENT_HELLO_CERTIFICATE_EXTENSION_ORDER_TC001(void)
{
#ifndef HITLS_TLS_FEATURE_CUSTOM_EXTENSION
    SKIP_TEST();
#else
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};
    StaplingMutationResult hello = {0};
    StaplingMutationResult certificate = {0};
    RecWrapper helloWrapper = {TRY_SEND_CLIENT_HELLO, REC_TYPE_HANDSHAKE, false, &hello, ReverseClientHelloExtensions};
    RecWrapper certWrapper = {TRY_SEND_CERTIFICATE, REC_TYPE_HANDSHAKE, false, &certificate,
        ReverseCertificateEntryExtensions};
    HITLS_CustomExtParams params = {
        .extType = 0xffa5, .context = HITLS_EX_TYPE_CLIENT_HELLO | HITLS_EX_TYPE_TLS1_3_CERTIFICATE,
        .addCb = StaplingAddCompanion, .parseCb = StaplingParseCompanion
    };
    const FrameCertItem *item = NULL;
    const FRAME_Extension *extension = NULL;
    uint16_t negotiated = 0;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Register a valid companion extension on both peers. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS13, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
        STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_AddCustomExtension(run.clientConfig, &params), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_AddCustomExtension(run.serverConfig, &params), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    /* 2. Reverse ClientHello, then switch to the Certificate hook at an explicit stop point. */
    RegisterWrapper(helloWrapper);
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, false, TRY_SEND_CERTIFICATE), HITLS_SUCCESS);
    RegisterWrapper(certWrapper);

    /* 3. Complete the handshake and check both extensions and unchanged OCSP bytes. */
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetNegotiatedVersion(FRAME_GetTlsCtx(run.client), &negotiated), HITLS_SUCCESS);
    ASSERT_EQ(negotiated, HITLS_VERSION_TLS13);
    extension = FRAME_FindExtension(run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.extensionItems, 0xffa5);
    ASSERT_TRUE(extension != NULL);
    ASSERT_TRUE(FRAME_FindExtension(extension->next, 0xffa5) == NULL);
    ASSERT_EQ(extension->data.size, 1);
    ASSERT_EQ(extension->data.data[0], 0xa5);
    item = run.messages[CERTIFICATE]->body.hsMsg.body.certificate.certItem;
    ASSERT_TRUE(item != NULL);
    extension = FRAME_FindExtension(item->extensionItems, 0xffa5);
    ASSERT_TRUE(extension != NULL);
    ASSERT_TRUE(FRAME_FindExtension(extension->next, 0xffa5) == NULL);
    ASSERT_EQ(extension->data.size, 1);
    ASSERT_EQ(extension->data.data[0], 0xa5);
    ASSERT_TRUE(hello.applied && hello.valid && certificate.applied && certificate.valid);
    ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
    ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    ASSERT_EQ(BSL_ERR_GetLastError(), 0);
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
#endif
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_SELECT_CARRIER_TC001
 * @brief Exercise stream TLS, DTLS and TLCP with their matching public configurations.
 * @param version Protocol version: TLS 1.2, TLS 1.3, DTLS 1.2 or TLCP 1.1.
 * @expect Only stream TLS 1.2/1.3 requests and delivers OCSP, using the correct carrier.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_SELECT_CARRIER_TC001(int version)
{
    StaplingRun run = {0};
    BSL_Buffer expectedResponseDer = {0};

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Create matching TLS, DTLS or TLCP peers with OCSP requested. */
    if (version == HITLS_VERSION_TLCP_DTLCP11) {
        run.version = version;
        run.clientConfig = HITLS_CFG_NewTLCPConfig();
        run.serverConfig = HITLS_CFG_NewTLCPConfig();
        ASSERT_TRUE(run.clientConfig != NULL && run.serverConfig != NULL);
        ASSERT_EQ(HITLS_CFG_SetStatusRequestType(run.clientConfig, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetStatusCb(run.clientConfig, StaplingClientStatusCallback, &run), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetStaplingOneCertCb(run.serverConfig,
            StaplingServerOcspResponseCallback, &run), HITLS_SUCCESS);
        run.client = FRAME_CreateTLCPLink(run.clientConfig, BSL_UIO_TCP, true);
        run.server = FRAME_CreateTLCPLink(run.serverConfig, BSL_UIO_TCP, false);
        ASSERT_TRUE(run.client != NULL && run.server != NULL);
        ASSERT_EQ(HITLS_SetMsgCb(FRAME_GetTlsCtx(run.client), StaplingMessageCallback), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_SetMsgCbArg(FRAME_GetTlsCtx(run.client), &run), HITLS_SUCCESS);
    } else {
        ASSERT_EQ(StaplingInitConfigs(&run, version, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
        ASSERT_EQ(StaplingLoadCertsAndKey(&run, STAPLING_CERTS_PATH "server.der", TLS_PARSE_FORMAT_ASN1,
            STAPLING_CERTS_PATH "server.key.der", TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
        ASSERT_EQ(StaplingLoadResponse(&run, STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
        ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    }

    if (version == HITLS_VERSION_TLS12 || version == HITLS_VERSION_TLS13) {
        ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
            &expectedResponseDer), HITLS_PKI_SUCCESS);
    }

    /* 2. Complete the handshake for the selected protocol. */
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check protocol-specific carriers and absence of OCSP on unsupported protocols. */
    if (version == HITLS_VERSION_TLS12 || version == HITLS_VERSION_TLS13) {
        if (version == HITLS_VERSION_TLS12) {
            ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, &expectedResponseDer));
        } else {
            ASSERT_TRUE(StaplingCheckTls13CertificateResponses(&run, &expectedResponseDer, 1));
        }
        ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
        ASSERT_TRUE(run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest.exState != MISSING_FIELD);
        ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], version == HITLS_VERSION_TLS12 ? 1 : 0);
    } else {
        ASSERT_TRUE(run.messages[CLIENT_HELLO]->body.hsMsg.body.clientHello.statusRequest.exState == MISSING_FIELD);
        ASSERT_EQ(run.callbacks.clientCalls, 0);
        ASSERT_EQ(run.callbacks.serverCalls, 0);
        ASSERT_EQ(run.messageCount[CERTIFICATION_STATUS], 0);
        ASSERT_TRUE(StaplingCheckClientOcspResponseListEmpty(FRAME_GetTlsCtx(run.client)));
    }
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

/**
 * @test SDV_TLS_OCSP_STAPLING_TLS12_SEND_STATUS_TC001
 * @brief Inspect the complete server-flight order for ECDHE and RSA mutual authentication.
 * @param rsa Key exchange: 0 selects ECDHE_ECDSA; 1 selects RSA.
 * @param mutual Client authentication: 0 disables it; 1 requires a client certificate.
 * @expect Empty acknowledgment, exact status body and CertificateStatus immediately after Certificate.
 */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_SEND_STATUS_TC001(int rsa, int mutual)
{
    StaplingMessageOrder order = {0};
    StaplingRun run = {.order = &order};
    const char *serverCertFile = rsa != 0 ? STAPLING_CERTS_PATH "rsa_server.der" :
        STAPLING_CERTS_PATH "server.der";
    const char *serverKeyFile = rsa != 0 ? STAPLING_CERTS_PATH "rsa_server.key.der" :
        STAPLING_CERTS_PATH "server.key.der";
    BSL_Buffer expectedResponseDer = {0};
    uint16_t suite = HITLS_RSA_WITH_AES_128_GCM_SHA256;
    uint32_t i = 0;
    const FRAME_HsExtArray8 *statusRequest = NULL;
    bool found = false;

    FRAME_Init();
    RegDefaultMemCallback();

    /* 1. Configure the server key exchange and optional client authentication. */
    ASSERT_EQ(StaplingInitConfigs(&run, HITLS_VERSION_TLS12, STATUS_REQUEST_TYPE_ENABLE), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadCertsAndKey(&run, serverCertFile, TLS_PARSE_FORMAT_ASN1,
        serverKeyFile, TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(StaplingLoadResponse(&run,
        rsa != 0 ? STAPLING_CERTS_PATH "rsa_ee_ocsp.der" : STAPLING_CERTS_PATH "ee_ocsp_issuer.der"), HITLS_SUCCESS);
    if (rsa != 0) {
        ASSERT_EQ(HITLS_CFG_SetCipherSuites(run.clientConfig, &suite, 1), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetCipherSuites(run.serverConfig, &suite, 1), HITLS_SUCCESS);
    }
    if (mutual != 0) {
        ASSERT_EQ(LoadStaplingClientCerts(run.clientConfig, run.serverConfig), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(run.serverConfig, true), HITLS_SUCCESS);
    }

    ASSERT_EQ(HITLS_OCSP_RespGenBuff(BSL_FORMAT_ASN1, (HITLS_OCSP_Resp *)run.responses[0],
        &expectedResponseDer), HITLS_PKI_SUCCESS);

    /* 2. Complete the TLS 1.2 handshake while recording message order. */
    ASSERT_EQ(StaplingNewLinks(&run), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(run.client, run.server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    /* 3. Check the empty acknowledgment and CertificateStatus before the next message. */
    ASSERT_TRUE(run.messages[SERVER_HELLO] != NULL);
    statusRequest = &run.messages[SERVER_HELLO]->body.hsMsg.body.serverHello.statusRequest;
    ASSERT_EQ(statusRequest->exState, INITIAL_FIELD);
    ASSERT_EQ(statusRequest->exData.size, 0);
    for (i = 0; i + 2 < order.count; i++) {
        if (order.messages[i] == CERTIFICATE) {
            ASSERT_EQ(order.messages[i + 1], CERTIFICATION_STATUS);
            ASSERT_EQ(order.messages[i + 2],
                      rsa == 0 ? SERVER_KEY_EXCHANGE : (mutual != 0 ? CERTIFICATE_REQUEST : SERVER_HELLO_DONE));
            found = true;
            break;
        }
    }
    ASSERT_TRUE(found);
    ASSERT_TRUE(StaplingCheckTls12CertificateStatus(&run, &expectedResponseDer));
    ASSERT_TRUE(StaplingCheckStatusCallbackSnapshots(&run, &expectedResponseDer, 1));
EXIT:
    BSL_SAL_FREE(expectedResponseDer.data);
    StaplingFree(&run);
}
/* END_CASE */

/* @
* @test  SDV_TLS_OCSP_STAPLING_TLS12_PARSE_CH_STRICT_TC031
* @spec  -
* @title  TLS 1.2: malformed ClientHello status_request bodies are rejected per RFC 6066.
* @precon  nan
* @brief
1. Create a TLS 1.2 server config and link.
2. Feed status_request extension bodies to ParseClientStatusRequest.
3. Check that malformed bodies (truncated, invalid ResponderID or
   request_extensions, empty) are rejected with decode_error, a valid body is
   accepted, and an unsupported status_type is ignored.
* @expect  1. Malformed body: rejected with decode_error. 2. Valid body: accepted and
statusExpected set. 3. Unsupported status_type: ignored.
* @prior  Level 2
* @auto  TRUE
@ */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_PARSE_CH_STRICT_TC031()
{
    FRAME_Init();
    RegDefaultMemCallback();
    HITLS_Config *config = NULL;
    FRAME_LinkObj *link = NULL;
    TLS_Ctx *tls = NULL;

    config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    link = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(link != NULL);
    tls = (TLS_Ctx *)FRAME_GetTlsCtx(link);
    tls->method.sendAlert = TestSendAlertRecord;

    /* A 2-byte body is too short for status_type(1) + responder_id_list
     * length(2) + request_extensions length(2); RFC 5246 section 7.2.2
     * requires decode_error for a length that cannot be decoded. */
    uint8_t shortBody[] = {0x01, 0x00};
    uint32_t off = 0;
    ParsePacket pkt = {.ctx = tls, .buf = shortBody, .bufLen = sizeof(shortBody), .bufOffset = &off};
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

    /* The responder_id_list carries one ResponderID whose DER is a single 0x00
     * byte; that is not a valid byName [1] / byKey [2] DER value, so the
     * supported extension cannot be decoded. */
    uint8_t badDerBody[] = {0x01, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00};
    off = 0;
    pkt.buf = badDerBody;
    pkt.bufLen = sizeof(badDerBody);
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

    /* A structurally valid request (empty responder_id_list and
     * request_extensions) is accepted and records the request. */
    uint8_t validBody[] = {0x01, 0x00, 0x00, 0x00, 0x00};
    off = 0;
    pkt.buf = validBody;
    pkt.bufLen = sizeof(validBody);
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_SUCCESS);
    ASSERT_TRUE(tls->statusExpected);

    /* RFC 6066 section 8 defines only ocsp(1); any other status_type is
     * ignored (the server cannot fulfil the request), matching OpenSSL. */
    tls->statusExpected = false;
    uint8_t otherTypeBody[] = {0x02, 0x00, 0x00, 0x00, 0x00};
    off = 0;
    pkt.buf = otherTypeBody;
    pkt.bufLen = sizeof(otherTypeBody);
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_SUCCESS);
    ASSERT_TRUE(!tls->statusExpected);

    /* A short body of an unsupported status_type is ignored too. */
    uint8_t shortOtherTypeBody[] = {0x02, 0x00};
    off = 0;
    pkt.buf = shortOtherTypeBody;
    pkt.bufLen = sizeof(shortOtherTypeBody);
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_SUCCESS);
    ASSERT_TRUE(!tls->statusExpected);

    /* A zero-length body cannot even carry status_type. */
    uint8_t dummyBody = 0;
    off = 0;
    pkt.buf = &dummyBody;
    pkt.bufLen = 0;
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

    /* RFC 6960 section 4.2.1: KeyHash is a SHA-1 hash (20 bytes), so a byKey
     * ResponderID carrying a 19-byte OCTET STRING is malformed. */
    uint8_t shortKeyBody[] = {
        0x01, 0x00, 0x19,          /* status_type, responder_id_list length 25 */
        0x00, 0x17,                /* responder_id length 23 */
        0xA2, 0x15, 0x04, 0x13,    /* byKey [2], OCTET STRING of 19 bytes */
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0x00, 0x00                 /* empty request_extensions */
    };
    off = 0;
    pkt.buf = shortKeyBody;
    pkt.bufLen = sizeof(shortKeyBody);
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

    /* A byKey ResponderID whose content is 20 raw bytes (not wrapped in an
     * OCTET STRING) is not a valid KeyHash. */
    uint8_t rawKeyBody[] = {
        0x01, 0x00, 0x18,          /* status_type, responder_id_list length 24 */
        0x00, 0x16,                /* responder_id length 22 */
        0xA2, 0x14,                /* byKey [2], 20 raw content bytes */
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0x00, 0x00
    };
    off = 0;
    pkt.buf = rawKeyBody;
    pkt.bufLen = sizeof(rawKeyBody);
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

    /* A byKey ResponderID with a trailing byte after the OCTET STRING does not
     * fill the element exactly. */
    uint8_t trailingKeyBody[] = {
        0x01, 0x00, 0x1B,          /* status_type, responder_id_list length 27 */
        0x00, 0x19,                /* responder_id length 25 */
        0xA2, 0x17, 0x04, 0x14,    /* byKey [2], OCTET STRING of 20 bytes */
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0x00,                      /* trailing byte */
        0x00, 0x00
    };
    off = 0;
    pkt.buf = trailingKeyBody;
    pkt.bufLen = sizeof(trailingKeyBody);
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

    /* DER requires the minimal length encoding (X.690 10.1). */
    uint8_t nonMinimalKeyBody[] = {
        0x01, 0x00, 0x1B,          /* status_type, responder_id_list length 27 */
        0x00, 0x19,                /* responder_id length 25 */
        0xA2, 0x17, 0x04, 0x81, 0x14, /* byKey [2], OCTET STRING, long-form length 20 */
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0x00, 0x00
    };
    off = 0;
    pkt.buf = nonMinimalKeyBody;
    pkt.bufLen = sizeof(nonMinimalKeyBody);
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

    /* A byKey ResponderID carrying exactly one 20-byte OCTET STRING is valid. */
    uint8_t validKeyBody[] = {
        0x01, 0x00, 0x1A,          /* status_type, responder_id_list length 26 */
        0x00, 0x18,                /* responder_id length 24 */
        0xA2, 0x16, 0x04, 0x14,    /* byKey [2], OCTET STRING of 20 bytes */
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0x00, 0x00
    };
    off = 0;
    pkt.buf = validKeyBody;
    pkt.bufLen = sizeof(validKeyBody);
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_SUCCESS);
    ASSERT_TRUE(tls->statusExpected);

    /* RFC 6960 section 4.2.1: byName content must be a single Name SEQUENCE;
     * an INTEGER is not a Name. */
    tls->statusExpected = false;
    uint8_t intNameBody[] = {
        0x01, 0x00, 0x07,          /* status_type, responder_id_list length 7 */
        0x00, 0x05,                /* responder_id length 5 */
        0xA1, 0x03, 0x02, 0x01, 0x01, /* byName [1], INTEGER 1 */
        0x00, 0x00
    };
    off = 0;
    pkt.buf = intNameBody;
    pkt.bufLen = sizeof(intNameBody);
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

    /* Two TLVs inside byName is not a single Name. */
    uint8_t twoNameBody[] = {
        0x01, 0x00, 0x08,          /* status_type, responder_id_list length 8 */
        0x00, 0x06,                /* responder_id length 6 */
        0xA1, 0x04, 0x30, 0x00, 0x30, 0x00, /* byName [1], two SEQUENCEs */
        0x00, 0x00
    };
    off = 0;
    pkt.buf = twoNameBody;
    pkt.bufLen = sizeof(twoNameBody);
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

    /* A byName ResponderID carrying exactly one Name SEQUENCE is valid. */
    uint8_t validNameBody[] = {
        0x01, 0x00, 0x13,          /* status_type, responder_id_list length 19 */
        0x00, 0x11,                /* responder_id length 17 */
        0xA1, 0x0F,                /* byName [1], content length 15 */
        0x30, 0x0D,                /* Name SEQUENCE */
        0x31, 0x0B,                /* RDN SET */
        0x30, 0x09,                /* AttributeTypeAndValue */
        0x06, 0x03, 0x55, 0x04, 0x03, /* OID 2.5.4.3 (CN) */
        0x0C, 0x02, 0x61, 0x62,    /* UTF8String "ab" */
        0x00, 0x00
    };
    off = 0;
    pkt.buf = validNameBody;
    pkt.bufLen = sizeof(validNameBody);
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_SUCCESS);
    ASSERT_TRUE(tls->statusExpected);

    /* RFC 5280 section 4.1.2.4: a Name is SEQUENCE OF SET OF
     * AttributeTypeAndValue. A single Name SEQUENCE whose content is not a SET
     * (here an OCTET STRING) violates the structure. */
    tls->statusExpected = false;
    uint8_t nonSetNameBody[] = {
        0x01, 0x00, 0x09,          /* status_type, responder_id_list length 9 */
        0x00, 0x07,                /* responder_id length 7 */
        0xA1, 0x05,                /* byName [1], content length 5 */
        0x30, 0x03, 0x04, 0x01, 0x00, /* Name SEQUENCE containing an OCTET STRING */
        0x00, 0x00
    };
    off = 0;
    pkt.buf = nonSetNameBody;
    pkt.bufLen = sizeof(nonSetNameBody);
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

    /* An empty RDNSequence (30 00) is a valid Name (RFC 5280 allows an empty
     * subject DN), so it is accepted. */
    tls->statusExpected = false;
    uint8_t emptyNameBody[] = {
        0x01, 0x00, 0x06,          /* status_type, responder_id_list length 6 */
        0x00, 0x04,                /* responder_id length 4 */
        0xA1, 0x02, 0x30, 0x00,    /* byName [1], empty Name SEQUENCE */
        0x00, 0x00
    };
    off = 0;
    pkt.buf = emptyNameBody;
    pkt.bufLen = sizeof(emptyNameBody);
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_SUCCESS);
    ASSERT_TRUE(tls->statusExpected);

    /* request_extensions must be a valid Extensions SEQUENCE; garbage DER is
     * rejected (RFC 6066 section 8, RFC 5246 section 7.2.2). */
    tls->statusExpected = false;
    uint8_t badExtBody[] = {0x01, 0x00, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00};
    off = 0;
    pkt.buf = badExtBody;
    pkt.bufLen = sizeof(badExtBody);
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

    /* Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension (RFC 5280 A.1): an
     * empty SEQUENCE is not a valid Extensions value. */
    uint8_t emptyExtBody[] = {0x01, 0x00, 0x00, 0x00, 0x02, 0x30, 0x00};
    off = 0;
    pkt.buf = emptyExtBody;
    pkt.bufLen = sizeof(emptyExtBody);
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

    /* A well-formed Extensions SEQUENCE (one unknown-OID extension) is
     * accepted. */
    uint8_t validExtBody[] = {
        0x01, 0x00, 0x00, 0x00, 0x0F, /* status_type, empty list, ext length 15 */
        0x30, 0x0D,                /* Extensions SEQUENCE */
        0x30, 0x0B,                /* Extension */
        0x06, 0x03, 0x2A, 0x03, 0x04, /* OID 1.2.3.4 */
        0x04, 0x04, 0x61, 0x62, 0x63, 0x64 /* OCTET STRING "abcd" */
    };
    off = 0;
    pkt.buf = validExtBody;
    pkt.bufLen = sizeof(validExtBody);
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_SUCCESS);
    ASSERT_TRUE(tls->statusExpected);

    /* Trailing bytes after the Extensions SEQUENCE are not part of the value. */
    tls->statusExpected = false;
    uint8_t trailingExtBody[] = {
        0x01, 0x00, 0x00, 0x00, 0x10, /* status_type, empty list, ext length 16 */
        0x30, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x2A, 0x03, 0x04, 0x04, 0x04, 0x61,
        0x62, 0x63, 0x64,
        0x00                      /* trailing byte */
    };
    off = 0;
    pkt.buf = trailingExtBody;
    pkt.bufLen = sizeof(trailingExtBody);
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;
    ASSERT_EQ(ParseClientStatusRequest(&pkt, NULL), HITLS_PARSE_INVALID_MSG_LEN);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);
    ASSERT_TRUE(!tls->statusExpected);

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(link);
}
/* END_CASE */

/* @
* @test  SDV_TLS_OCSP_STAPLING_TLS12_PARSE_SH_STRICT_TC032
* @spec  -
* @title  TLS 1.2: a non-empty ServerHello status_request echo is rejected with decode_error.
* @precon  nan
* @brief
1. Create a TLS 1.2 client config that requests OCSP stapling and a link.
2. Feed a non-empty ServerHello status_request body to ParseServerStatusRequest.
3. Check that it is rejected with decode_error (RFC 6066 section 8 requires an
   empty extension_data; RFC 5246 section 7.2.2 mandates decode_error for the
   incorrect length), and an empty body is accepted.
* @expect  1. Non-empty body: rejected with ALERT_DECODE_ERROR. 2. Empty body: accepted.
* @prior  Level 2
* @auto  TRUE
@ */
/* BEGIN_CASE */
void SDV_TLS_OCSP_STAPLING_TLS12_PARSE_SH_STRICT_TC032()
{
    FRAME_Init();
    RegDefaultMemCallback();
    HITLS_Config *config = NULL;
    FRAME_LinkObj *link = NULL;
    TLS_Ctx *tls = NULL;

    config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(HITLS_CFG_SetStatusRequestType(config, HITLS_STATUS_REQUEST_TYPE_OCSP), HITLS_SUCCESS);
    link = FRAME_CreateLink(config, BSL_UIO_TCP);
    ASSERT_TRUE(link != NULL);
    tls = (TLS_Ctx *)FRAME_GetTlsCtx(link);
    tls->method.sendAlert = TestSendAlertRecord;
    g_lastAlertDesc = ALERT_CLOSE_NOTIFY;

    /* A non-empty ServerHello status_request body is a length violation: the
     * body must be empty, so the extension cannot be decoded. */
    uint8_t nonEmptyBody[] = {0x00};
    uint32_t off = 0;
    ParsePacket pkt = {.ctx = tls, .buf = nonEmptyBody, .bufLen = sizeof(nonEmptyBody), .bufOffset = &off};
    ASSERT_NE(ParseServerStatusRequest(&pkt), HITLS_SUCCESS);
    ASSERT_EQ(g_lastAlertDesc, ALERT_DECODE_ERROR);

    /* An empty body is the legal acknowledgment. */
    off = 0;
    pkt.buf = nonEmptyBody;
    pkt.bufLen = 0;
    ASSERT_EQ(ParseServerStatusRequest(&pkt), HITLS_SUCCESS);
    ASSERT_TRUE(tls->statusExpected);

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(link);
}
/* END_CASE */
