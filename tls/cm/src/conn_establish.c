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

#include "hitls_build.h"
#include <string.h>
#include "tls_binlog_id.h"
#include "bsl_log_internal.h"
#include "bsl_err_internal.h"
#include "hitls.h"
#include "hitls_error.h"
#include "hitls_type.h"
#include "tls.h"
#include "hs.h"
#include "alert.h"
#ifdef HITLS_TLS_FEATURE_STATUS_REQUEST
#include "status_request.h"
#endif
#include "conn_init.h"
#include "conn_common.h"
#include "rec.h"
#include "app.h"
#include "bsl_uio.h"
#include "record.h"
#include "hs_ctx.h"
#include "hs_state_recv.h"
#include "hs_state_send.h"
#include "hs_common.h"
#include "config_check.h"
#include "sal_net.h"
#include "conn_async.h"
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
#include "quic_tls_internal.h"
#endif

#if defined(HITLS_TLS_PROTO_DATAGRAM) && defined(HITLS_BSL_UIO_UDP)
#define DTLS_MAX_MTU_OVERHEAD 48    /* Max overhead, ipv6 40 + udp 8 */
#endif
#define DATA_MAX_LENGTH 1024
static int32_t ConnectEventInIdleState(HITLS_Ctx *ctx)
{
#if defined(HITLS_TLS_PROTO_TLCP11) && defined(HITLS_TLS_CONFIG_VERSION)
    if (ctx->isClient && IS_SUPPORT_TLS(ctx->config.tlsConfig.originVersionMask) &&
        IS_SUPPORT_TLCP(ctx->config.tlsConfig.originVersionMask)) {
        ctx->config.tlsConfig.originVersionMask &= ~TLCP11_VERSION_BIT;
        HITLS_SetVersionForbid(ctx, TLCP11_VERSION_BIT);
    }
#endif
#ifdef HITLS_TLS_PROTO_DTLCP11
    if (ctx->isClient && IS_SUPPORT_DTLS(ctx->config.tlsConfig.originVersionMask) &&
        IS_SUPPORT_TLCP(ctx->config.tlsConfig.originVersionMask)) {
        ctx->config.tlsConfig.originVersionMask &= ~DTLCP11_VERSION_BIT;
        HITLS_SetVersionForbid(ctx, DTLCP11_VERSION_BIT);
    }
#endif
    int32_t ret = CONN_Init(ctx);
    if (ret != HITLS_SUCCESS) {
        return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16487, "CONN_Init fail");
    }

    ChangeConnState(ctx, CM_STATE_HANDSHAKING);

    // In idle state, after initialization, the handshake process is directly started. Therefore, the handshake status
    // function is directly invoked.
    return CommonEventInHandshakingState(ctx);
}

static int32_t AcceptEventInIdleState(HITLS_Ctx *ctx)
{
    int32_t ret = CONN_Init(ctx);
    if (ret != HITLS_SUCCESS) {
        return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16488, "CONN_Init fail");
    }

    ChangeConnState(ctx, CM_STATE_HANDSHAKING);

    // In idle state, after initialization, the handshake process is directly started. Therefore, the handshake status
    // function is directly invoked.
    return CommonEventInHandshakingState(ctx);
}

static int32_t EstablishEventInTransportingState(HITLS_Ctx *ctx)
{
    (void)ctx;
    // In the renegotiation state, the renegotiation handshake procedure is started.
    return HITLS_SUCCESS;
}

static int32_t EstablishEventInRenegotiationState(HITLS_Ctx *ctx)
{
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
    // In the renegotiation state, the renegotiation handshake procedure is started.
    int32_t ret = CommonEventInRenegotiationState(ctx);
    if (ret != HITLS_SUCCESS) {
        if (ret == HITLS_REC_NORMAL_RECV_UNEXPECT_MSG && ctx->state != CM_STATE_ALERTED) {
            // In this case, the HITLS initiates renegotiation, but the peer end does not respond to the renegotiation
            // request but returns an APP message. In this case, the success message should be returned.
            return HITLS_SUCCESS;
        }
        return ret;
    }
    return HITLS_SUCCESS;
#else
    (void)ctx;
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15405, BSL_LOG_LEVEL_FATAL, BSL_LOG_BINLOG_TYPE_RUN,
        "invalid conn states %d", CM_STATE_RENEGOTIATION, NULL, NULL, NULL);
    return HITLS_INTERNAL_EXCEPTION;
#endif
}

#ifdef HITLS_TLS_PROTO_CLOSE_STATE
static int32_t CloseEventInRenegotiationState(HITLS_Ctx *ctx)
{
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
    if ((ctx->shutdownState & HITLS_SENT_SHUTDOWN) == 0) {
        ALERT_Send(ctx, ALERT_LEVEL_WARNING, ALERT_CLOSE_NOTIFY);
        int32_t ret = ALERT_Flush(ctx);
        if (ret != HITLS_SUCCESS) {
            bool retry = ret == HITLS_REC_NORMAL_IO_BUSY && IS_SUPPORT_STREAM(ctx->config.tlsConfig.originVersionMask);
            ChangeConnState(ctx, retry ? CM_STATE_ALERTING : CM_STATE_ALERTED);
            return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16528, "ALERT_Flush fail");
        }
        ctx->shutdownState |= HITLS_SENT_SHUTDOWN;
    }
    /* In the renegotiation state, if the Hitls_Close interface is invoked, the link is directly disconnected and
     * read and write operations are not allowed. */
    ctx->shutdownState |= HITLS_RECEIVED_SHUTDOWN;
    ChangeConnState(ctx, CM_STATE_CLOSED);

    return HITLS_SUCCESS;
#else
    (void)ctx;
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15406, BSL_LOG_LEVEL_FATAL, BSL_LOG_BINLOG_TYPE_RUN,
        "invalid conn states %d", CM_STATE_RENEGOTIATION, NULL, NULL, NULL);
    return HITLS_INTERNAL_EXCEPTION;
#endif
}
#endif

static int32_t EstablishEventInAlertedState(HITLS_Ctx *ctx)
{
    (void)ctx;
    // Directly return a message indicating that the link status is abnormal.
    return HITLS_CM_LINK_FATAL_ALERTED;
}

#ifdef HITLS_TLS_PROTO_CLOSE_STATE
static int32_t EstablishEventInClosedState(HITLS_Ctx *ctx)
{
    (void)ctx;
    // Directly return a message indicating that the link status is abnormal.
    return HITLS_CM_LINK_CLOSED;
}

static int32_t CloseEventInIdleState(HITLS_Ctx *ctx)
{
    ChangeConnState(ctx, CM_STATE_CLOSED);
    ctx->shutdownState |= (HITLS_SENT_SHUTDOWN | HITLS_RECEIVED_SHUTDOWN);
    return HITLS_SUCCESS;
}

static int32_t CloseEventInHandshakingState(HITLS_Ctx *ctx)
{
    if ((ctx->shutdownState & HITLS_SENT_SHUTDOWN) == 0) {
        ALERT_Send(ctx, ALERT_LEVEL_WARNING, ALERT_CLOSE_NOTIFY);
        int32_t ret = ALERT_Flush(ctx);
        if (ret != HITLS_SUCCESS) {
            bool retry = ret == HITLS_REC_NORMAL_IO_BUSY && IS_SUPPORT_STREAM(ctx->config.tlsConfig.originVersionMask);
            ChangeConnState(ctx, retry ? CM_STATE_ALERTING : CM_STATE_ALERTED);
            return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16463, "ALERT_Flush fail");
        }
        ctx->shutdownState |= HITLS_SENT_SHUTDOWN;
    }
    /* In the handshaking state, if the close function is invoked, the link is directly disconnected and read and
     * write operations are not allowed. */
    ctx->shutdownState |= HITLS_RECEIVED_SHUTDOWN;
    ChangeConnState(ctx, CM_STATE_CLOSED);

    return HITLS_SUCCESS;
}

static int32_t CloseEventInTransportingState(HITLS_Ctx *ctx)
{
    if ((ctx->shutdownState & HITLS_SENT_SHUTDOWN) == 0) {
        ALERT_Send(ctx, ALERT_LEVEL_WARNING, ALERT_CLOSE_NOTIFY);
        int32_t ret = ALERT_Flush(ctx);
        if (ret != HITLS_SUCCESS) {
            ChangeConnState(ctx, CM_STATE_ALERTING);
            return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16490, "ALERT_Flush fail");
        }
        ctx->shutdownState |= HITLS_SENT_SHUTDOWN;
    }

    ChangeConnState(ctx, CM_STATE_CLOSED);
    return HITLS_SUCCESS;
}

static int32_t CloseEventInAlertingState(HITLS_Ctx *ctx)
{
    /* If there are fatal alerts that are not sent, the system continues to send the alert. Otherwise, the system sends
     * the close_notify alert */
    ALERT_Send(ctx, ALERT_LEVEL_WARNING, ALERT_CLOSE_NOTIFY);
    return CommonEventInAlertingState(ctx);
}

static int32_t CloseEventInAlertedState(HITLS_Ctx *ctx)
{
    /*
     * 1. Receive a fatal alert from the peer end.
     * 2. A fatal alert has been sent to the peer end.
     * 3. Receive the close notification from the peer end.
     */
    // In the alerted state, read and write are not allowed.
    ChangeConnState(ctx, CM_STATE_CLOSED);
    ctx->shutdownState |= (HITLS_SENT_SHUTDOWN | HITLS_RECEIVED_SHUTDOWN);
    return HITLS_SUCCESS;
}

static int32_t CloseEventInClosedState(HITLS_Ctx *ctx)
{
    int32_t ret;

    if (ctx->recCtx == NULL || ctx->alertCtx == NULL) {
        return HITLS_SUCCESS;
    }

    /* When a user invokes the close function for the first time, a close notify message is sent to the peer end. When
     * the user invokes the close function for the second time, the user attempts to receive the close notify message.
     */
    if ((ctx->shutdownState & HITLS_RECEIVED_SHUTDOWN) == 0) {
        uint8_t data[DATA_MAX_LENGTH];  // Discard the received APP message.
        uint32_t readLen = 0;

        ALERT_CleanInfo(ctx);

        ret = APP_Read(ctx, data, sizeof(data), &readLen);
        if (ret == HITLS_SUCCESS) {
            return HITLS_SUCCESS;
        }

        if (ALERT_GetFlag(ctx) == false) {
            return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16491, "Read fail");
        }

        int32_t alertRet = AlertEventProcess(ctx);
        if (alertRet == HITLS_CM_LINK_CLOSED) {
            return HITLS_SUCCESS;
        }
        if (alertRet != HITLS_SUCCESS) {
            return RETURN_ERROR_NUMBER_PROCESS(alertRet, BINLOG_ID16492, "AlertEventProcess fail");
        }
        return ret;
    }

    if ((ctx->shutdownState & HITLS_SENT_SHUTDOWN) == 0) {
        ALERT_Send(ctx, ALERT_LEVEL_WARNING, ALERT_CLOSE_NOTIFY);
        ret = ALERT_Flush(ctx);
        if (ret != HITLS_SUCCESS) {
            ChangeConnState(ctx, CM_STATE_ALERTING);
            return ret;
        }
        ctx->shutdownState |= HITLS_SENT_SHUTDOWN;
    }

    ChangeConnState(ctx, CM_STATE_CLOSED);
    return HITLS_SUCCESS;
}
#endif

// Check and process the CTX status before HITLS_Connect and HITLS_Accept.
int32_t ProcessCtxState(HITLS_Ctx *ctx)
{
    int32_t ret;

    if (ctx == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16493, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "input null", 0, 0, 0, 0);
        return HITLS_NULL_INPUT;
    }

    /* Process the unsent alert message first, and then enter the corresponding state processing function based on the
     * processing result */
    if (GetConnState(ctx) == CM_STATE_ALERTING) {
        ret = CommonEventInAlertingState(ctx);
        if (ret != HITLS_SUCCESS) {
            /* If the alert fails to be sent, a response is returned to the user */
            return ret;
        }
    }

    if ((GetConnState(ctx) >= CM_STATE_END) || (GetConnState(ctx) == CM_STATE_ALERTING)) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16494, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "internal exception occurs", 0, 0, 0, 0);
        /* If the alert message is sent successfully, the system switches to another state. Otherwise, an internal
         * exception occurs */
        return HITLS_INTERNAL_EXCEPTION;
    }

    return HITLS_SUCCESS;
}

int32_t HITLS_SetEndPoint(HITLS_Ctx *ctx, bool isClient)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    if (GetConnState(ctx) != CM_STATE_IDLE) {
        return HITLS_MSG_HANDLE_STATE_ILLEGAL;
    }

    ctx->isClient = isClient;

    return HITLS_SUCCESS;
}

static void SetTlsMinMaxVersion(TLS_Config *config)
{
    const uint32_t tlsVersionBits[] = {TLS12_VERSION_BIT, TLS13_VERSION_BIT};
    const uint16_t tlsVersions[] = {HITLS_VERSION_TLS12, HITLS_VERSION_TLS13};
    const uint32_t dtlsVersionBits[] = {DTLS12_VERSION_BIT, DTLS13_VERSION_BIT};
    const uint16_t dtlsVersions[] = {HITLS_VERSION_DTLS12, HITLS_VERSION_DTLS13};
    const uint32_t *versionBits = tlsVersionBits;
    const uint16_t *versions = tlsVersions;
    uint32_t versionBitsSize = sizeof(tlsVersionBits) / sizeof(uint32_t);

    if (IS_SUPPORT_DTLS(config->version)) {
        versionBits = dtlsVersionBits;
        versions = dtlsVersions;
        versionBitsSize = sizeof(dtlsVersionBits) / sizeof(uint32_t);
    }
    for (uint32_t i = 0; i < versionBitsSize; i++) {
        if ((config->version & versionBits[i]) == versionBits[i]) {
            config->minVersion = versions[i];
            break;
        }
    }
    for (int32_t i = (int32_t)versionBitsSize - 1; i >= 0; i--) {
        if ((config->version & versionBits[i]) == versionBits[i]) {
            config->maxVersion = versions[i];
            break;
        }
    }
}

static int32_t ProcessEvent(HITLS_Ctx *ctx, ManageEventProcess proc)
{
    return proc(ctx);
}
static int32_t SetConnState(HITLS_Ctx *ctx, bool isClient)
{
    TLS_Config *config = &ctx->config.tlsConfig;
    if (config->endpoint == HITLS_ENDPOINT_UNDEFINED) {
        config->endpoint = isClient ? HITLS_ENDPOINT_CLIENT : HITLS_ENDPOINT_SERVER;
    }
    if (config->endpoint == HITLS_ENDPOINT_SERVER) {
        /* Sever can have version bit holes */
        SetTlsMinMaxVersion(config);
        return HITLS_SetEndPoint(ctx, false);
    }
    return HITLS_SetEndPoint(ctx, true);
}

int32_t HITLS_ConnectInternal(HITLS_Ctx *ctx)
{
    int32_t ret = ProcessCtxState(ctx);
    // Process the alerting state
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ctx->allowAppOut = false;
    if (GetConnState(ctx) == CM_STATE_IDLE) {
        ret = SetConnState(ctx, true);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }

#ifdef HITLS_TLS_FEATURE_DTLS_CID
    ret = CommonCheckPostHandshakeCid(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif
#if defined(HITLS_TLS_PROTO_DTLS13) && defined(HITLS_TLS_FEATURE_KEY_UPDATE)
    ret = CommonCheckDtls13PendingKeyUpdate(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif
    ManageEventProcess connectEventProcess[CM_STATE_END] = {
        ConnectEventInIdleState,
        CommonEventInHandshakingState,
        EstablishEventInTransportingState,
        EstablishEventInRenegotiationState,
        NULL,  // The alerting phase has been processed in the ProcessCtxState function
        EstablishEventInAlertedState,
#ifdef HITLS_TLS_PROTO_CLOSE_STATE
        EstablishEventInClosedState
#endif
    };

    ManageEventProcess proc = connectEventProcess[GetConnState(ctx)];
    return ProcessEvent(ctx, proc);
}

int32_t HITLS_Connect(HITLS_Ctx *ctx)
{
#ifdef HITLS_TLS_FEATURE_MODE_ASYNC
    HITLS_ASYNC_ARGS args = {0};
    args.ctx = ctx;
    args.op = HITLS_ASYNC_OP_CONNECT;
    return HITLS_AsyncRun(&args);
#else
    return HITLS_ConnectInternal(ctx);
#endif
}

int32_t HITLS_AcceptInternal(HITLS_Ctx *ctx)
{
    int32_t ret = ProcessCtxState(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ctx->allowAppOut = false;

    if (GetConnState(ctx) == CM_STATE_IDLE) {
        ret = SetConnState(ctx, false);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }
#ifdef HITLS_TLS_FEATURE_PHA
    ret = CommonCheckPostHandshakeAuth(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif
#ifdef HITLS_TLS_FEATURE_DTLS_CID
    ret = CommonCheckPostHandshakeCid(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif
#if defined(HITLS_TLS_PROTO_DTLS13) && defined(HITLS_TLS_FEATURE_KEY_UPDATE)
    ret = CommonCheckDtls13PendingKeyUpdate(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif
    ManageEventProcess acceptEventProcess[CM_STATE_END] = {
        AcceptEventInIdleState,
        CommonEventInHandshakingState,
        EstablishEventInTransportingState,
        EstablishEventInRenegotiationState,
        NULL,
        EstablishEventInAlertedState,
#ifdef HITLS_TLS_PROTO_CLOSE_STATE
        EstablishEventInClosedState
#endif
    };

    ManageEventProcess proc = acceptEventProcess[GetConnState(ctx)];
    return ProcessEvent(ctx, proc);
}

int32_t HITLS_Accept(HITLS_Ctx *ctx)
{
#ifdef HITLS_TLS_FEATURE_MODE_ASYNC
    HITLS_ASYNC_ARGS args = {0};
    args.ctx = ctx;
    args.op = HITLS_ASYNC_OP_ACCEPT;
    return HITLS_AsyncRun(&args);
#else
    return HITLS_AcceptInternal(ctx);
#endif
}

#if defined(HITLS_TLS_PROTO_DTLS12) && defined(HITLS_BSL_UIO_UDP) && defined(HITLS_BSL_SAL_NET)
int32_t HITLS_Listen(HITLS_Ctx *ctx, BSL_SAL_SockAddr clientAddr)
{
    if (ctx == NULL || clientAddr == NULL) {
        return HITLS_NULL_INPUT;
    }

    BSL_UIO *uio = HITLS_GetUio(ctx);
    BSL_UIO *rUio = uio;
#ifdef HITLS_TLS_FEATURE_FLIGHT
    rUio = HITLS_GetReadUio(ctx);
#endif
    if (uio == NULL || rUio == NULL) {
        return HITLS_UIO_NOT_SET;
    }
    TLS_Config *config = &ctx->config.tlsConfig;
    uint32_t versions = config->version & (DTLS12_VERSION_BIT | DTLCP11_VERSION_BIT);
    if (versions == 0) {
        return HITLS_UNSUPPORT_TLS_VERSION;
    }

    CookieInfo cookieInfo = ctx->negotiatedInfo.cookieInfo;
    int32_t ret = HITLS_Clear(ctx);
    ctx->negotiatedInfo.cookieInfo = cookieInfo;
    BSL_SAL_CleanseData(&cookieInfo, sizeof(cookieInfo));
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#ifdef HITLS_BSL_ERR
    BSL_ERR_ClearError();
#endif

    if (versions != config->version) {
        config->version = versions;
        ChangeMinMaxVersion(versions, config->originVersionMask, &config->minVersion, &config->maxVersion);
    }

    ctx->isClient = false;
    ret = CONN_Init(ctx);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16495, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "CONN_Init fail", 0, 0, 0, 0);
        return ret;
    }
    ChangeConnState(ctx, CM_STATE_HANDSHAKING);
    ctx->isDtlsListen = true;
    do {
        ret = HS_DtlsRecvClientHello(ctx);
        if (ret == HITLS_SUCCESS && HS_GetState(ctx) == TRY_SEND_HELLO_VERIFY_REQUEST) {
            ret = HS_SendMsgProcess(ctx);
#ifdef HITLS_TLS_FEATURE_FLIGHT
            if (ret == HITLS_SUCCESS && config->isFlightTransmitEnable) {
                ret = REC_FlightTransmit(ctx);
            }
#endif
        }
    } while (!ctx->hsCtx->isListenAccepted && ret == HITLS_SUCCESS);

    BSL_SAL_SockAddr peerAddr = NULL;
    if (ret == HITLS_SUCCESS && SAL_SockAddrNew(&peerAddr) != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
        ret = HITLS_MEMALLOC_FAIL;
    }
    if (ret == HITLS_SUCCESS &&
        BSL_UIO_Ctrl(rUio, BSL_UIO_GET_PEER_IP_ADDR, (int32_t)SAL_SockAddrSize(peerAddr), peerAddr) != BSL_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16496, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "GET_PEER_IP_ADDR fail", 0, 0, 0, 0);
        ret = HITLS_MEMCPY_FAIL;
    } else if (ret == HITLS_SUCCESS) {
        SAL_SockAddrCopy(clientAddr, peerAddr);
#ifdef HITLS_TLS_FEATURE_ANTI_REPLAY
        if (BSL_UIO_GetUioChainTransportType(ctx->uio, BSL_UIO_UDP)) {
            /* The initial ServerHello uses the accepted ClientHello's record sequence number (RFC 6347, 4.2.1). */
            uint64_t seq = RecConnGetSeqNum(ctx->recCtx->writeStates.currentState);
            RecAntiReplayUpdate(&ctx->recCtx->readStates.currentState->window, seq);
        }
#endif
    }
    SAL_SockAddrFree(peerAddr);
    if (ret != HITLS_SUCCESS) {
        HS_ReassQueueClear(ctx);
        ctx->hsCtx->isListenAccepted = false;
    }
    ctx->isDtlsListen = false;
    return ret;
}
#endif /* #if defined(HITLS_TLS_PROTO_DTLS12) && defined(HITLS_BSL_UIO_UDP) && defined(HITLS_BSL_UIO_ADDR) */

#ifdef HITLS_TLS_PROTO_CLOSE_STATE
int32_t HITLS_Close(HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    if (QUIC_TLS_IsMode(ctx)) {
        return HITLS_CONFIG_UNSUPPORT;
    }
#endif
#ifdef HITLS_TLS_FEATURE_MODE_ASYNC
    if (ctx->asyncTask != NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17428, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                              "close rejected while async task outstanding", 0, 0, 0, 0);
        return HITLS_ASYNC_ERR_OPERATION_BUSY;
    }
#endif

    ctx->userShutDown = 1;

    if (ctx->config.tlsConfig.isQuietShutdown) {
        ctx->shutdownState |= (HITLS_SENT_SHUTDOWN | HITLS_RECEIVED_SHUTDOWN);
        ChangeConnState(ctx, CM_STATE_CLOSED);
        return HITLS_SUCCESS;
    }

    ManageEventProcess closeEventProcess[CM_STATE_END] = {
        CloseEventInIdleState,
        CloseEventInHandshakingState,  // Notify is sent to the peer end when the close interface is invoked during and
                                        // after link establishment.
        CloseEventInTransportingState,  // Therefore, the same function is used for processing.
        CloseEventInRenegotiationState, // In the renegotiation process, invoking the close function also sends a notify
                                        // message to the peer end.
        CloseEventInAlertingState,
        CloseEventInAlertedState,
        CloseEventInClosedState};

    if (GetConnState(ctx) >= CM_STATE_END) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16497, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "internal exception occurs", 0, 0, 0, 0);
        return HITLS_INTERNAL_EXCEPTION;
    }

    int32_t ret;

    do {
        ManageEventProcess proc = closeEventProcess[GetConnState(ctx)];
        ret = ProcessEvent(ctx, proc);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    } while (GetConnState(ctx) != CM_STATE_CLOSED);

    return HITLS_SUCCESS;
}
#else /* HITLS_TLS_PROTO_CLOSE_STATE */
int32_t HITLS_Close(HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    if (QUIC_TLS_IsMode(ctx)) {
        return HITLS_CONFIG_UNSUPPORT;
    }
#endif
#ifdef HITLS_TLS_FEATURE_MODE_ASYNC
    if (ctx->asyncTask != NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17428, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                              "close rejected while async task outstanding", 0, 0, 0, 0);
        return HITLS_ASYNC_ERR_OPERATION_BUSY;
    }
#endif

    if (ctx->recCtx == NULL || ctx->alertCtx == NULL) {
        return HITLS_SUCCESS;
    }
    ALERT_Send(ctx, ALERT_LEVEL_WARNING, ALERT_CLOSE_NOTIFY);
    return ALERT_Flush(ctx);
}
#endif /* HITLS_TLS_PROTO_CLOSE_STATE */

int32_t HITLS_GetError(const HITLS_Ctx *ctx, int32_t ret)
{
    if (ctx == NULL) {
        /* Unknown error */
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_ERR_SYSCALL, BINLOG_ID16498, "ctx null");
    }

    /* No internal error occurs in the SSL */
    if (ret == HITLS_SUCCESS) {
        return HITLS_SUCCESS;
    }

    if (ret == HITLS_CALLBACK_CLIENT_HELLO_RETRY) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_WANT_CLIENT_HELLO_CB, BINLOG_ID16500,
            "ClientHello callback needs to be retried");
    }
    if (ret == HITLS_CALLBACK_CERT_RETRY) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_WANT_X509_LOOKUP, BINLOG_ID16503,
            "Certificate callback needs to be retried");
    }

#ifdef HITLS_TLS_FEATURE_MODE_ASYNC
    if (ret == HITLS_ASYNC_ERR_PAUSED && ctx->rwstate == HITLS_ASYNC_PAUSED) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_WANT_ASYNC, BINLOG_ID17429,
                                           "async paused, call the same api again after notification");
    }
    if (ret == HITLS_ASYNC_ERR_NO_JOB && ctx->rwstate == HITLS_ASYNC_NO_JOBS) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_WANT_ASYNC_JOB, BINLOG_ID17430,
                                           "no free async job, retry after other tasks released");
    }
#endif /* HITLS_TLS_FEATURE_MODE_ASYNC */

    if (ret == HITLS_REC_NORMAL_IO_BUSY) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_WANT_WRITE, BINLOG_ID16501, "write processes need to be retried");
    }

    if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_WANT_READ, BINLOG_ID16502, "read processes need to be retried");
    }

    if (ret == HITLS_REC_ERR_IO_EXCEPTION || ret == HITLS_REC_NORMAL_IO_EOF) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_ERR_SYSCALL, BINLOG_ID16499, "Unacceptable exceptions occured");
    }

    /* ALERTED state ,indicating that the TLS protocol is faulty and the link is abnormal */
    if (ctx->state == CM_STATE_ALERTED || ctx->state == CM_STATE_ALERTING) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_ERR_TLS, BINLOG_ID16507, "TLS protocol is faulty");
    }

    /* Unknown error */
    return RETURN_ERROR_NUMBER_PROCESS(HITLS_ERR_SYSCALL, BINLOG_ID16508, "unknown error");
}

#ifdef HITLS_TLS_CONFIG_STATE
int32_t HITLS_IsHandShakeDone(const HITLS_Ctx *ctx, uint8_t *isDone)
{
    if (ctx == NULL || isDone == NULL) {
        return HITLS_NULL_INPUT;
    }

    *isDone = 0;
    if (ctx->state == CM_STATE_TRANSPORTING) {
        *isDone = 1;
    }

    return HITLS_SUCCESS;
}

int32_t HITLS_GetHandShakeState(const HITLS_Ctx *ctx, uint32_t *state)
{
    if (ctx == NULL || state == NULL) {
        return HITLS_NULL_INPUT;
    }

    uint32_t hsState = TLS_IDLE;
    /* In initialization state */
    if (ctx->state == CM_STATE_IDLE) {
        hsState = TLS_IDLE;
    }

    /* The link has been set up */
    if (ctx->state == CM_STATE_TRANSPORTING) {
        hsState = TLS_CONNECTED;
    }

    /* The link is being established. If hsctx is not empty, obtain the status */
    if (ctx->state == CM_STATE_HANDSHAKING ||
        ctx->state == CM_STATE_RENEGOTIATION) {
        hsState = HS_GetState(ctx);
    }

    if (ctx->state == CM_STATE_ALERTING) {
        /* If hsCtx is not empty, it indicates that the link is being established. Obtain the corresponding status */
        if (ctx->hsCtx != NULL) {
            hsState = HS_GetState(ctx);
        } else {
            /* After the link is established, the hsCtx is released. In this case, the hsCtx is in connected state */
            hsState = TLS_CONNECTED;
        }
    }

    if (ctx->state == CM_STATE_ALERTED
#ifdef HITLS_TLS_PROTO_CLOSE_STATE
        || ctx->state == CM_STATE_CLOSED
#endif
    ) {
        if (ctx->preState == CM_STATE_IDLE && ctx->hsCtx == NULL) {
            hsState = TLS_IDLE;
        } else if (ctx->hsCtx != NULL) {
            /* If the value of ctx->hsCtx is not NULL, it indicates that the link is being established */
            hsState = HS_GetState(ctx);
        } else {
            /* If hsCtx is NULL, the link has been established */
            hsState = TLS_CONNECTED;
        }
    }

    *state = hsState;
    return HITLS_SUCCESS;
}

int32_t HITLS_IsHandShaking(const HITLS_Ctx *ctx, bool *isHandShaking)
{
    if (ctx == NULL || isHandShaking == NULL) {
        return HITLS_NULL_INPUT;
    }

    *isHandShaking = false;
    uint32_t state = GetConnState(ctx);
    if ((state == CM_STATE_HANDSHAKING) || (state == CM_STATE_RENEGOTIATION)) {
        *isHandShaking = true;
    }
    return HITLS_SUCCESS;
}

int32_t HITLS_IsBeforeHandShake(const HITLS_Ctx *ctx, bool *isBefore)
{
    if (ctx == NULL || isBefore == NULL) {
        return HITLS_NULL_INPUT;
    }
    *isBefore = false;
    if (GetConnState(ctx) == CM_STATE_IDLE) {
        *isBefore = true;
    }
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_CONFIG_STATE */

#if defined(HITLS_TLS_PROTO_DATAGRAM) && defined(HITLS_BSL_UIO_UDP)
int32_t HITLS_SetLinkMtu(HITLS_Ctx *ctx, uint16_t linkMtu)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    if (linkMtu < DTLS_MIN_MTU) {
        return HITLS_CONFIG_INVALID_LENGTH;
    }

    ctx->config.linkMtu = linkMtu;
    return HITLS_SUCCESS;
}

int32_t HITLS_SetMtu(HITLS_Ctx *ctx, uint16_t mtu)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    if (mtu < DTLS_MIN_MTU - DTLS_MAX_MTU_OVERHEAD) {
        return HITLS_CONFIG_INVALID_LENGTH;
    }

    ctx->config.pmtu = mtu;
    ctx->mtuModified = true;
    return HITLS_SUCCESS;
}

int32_t HITLS_SetNoQueryMtu(HITLS_Ctx *ctx, bool noQueryMtu)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    ctx->config.tlsConfig.noQueryMtu = noQueryMtu;
    return HITLS_SUCCESS;
}

int32_t HITLS_GetNoQueryMtu(const HITLS_Ctx *ctx, bool *noQueryMtu)
{
    if (ctx == NULL || noQueryMtu == NULL) {
        return HITLS_NULL_INPUT;
    }
    *noQueryMtu = ctx->config.tlsConfig.noQueryMtu;
    return HITLS_SUCCESS;
}

#ifdef HITLS_TLS_FEATURE_MTU_QUERY
int32_t HITLS_GetNeedQueryMtu(HITLS_Ctx *ctx, bool *needQueryMtu)
{
    if (ctx == NULL || needQueryMtu == NULL) {
        return HITLS_NULL_INPUT;
    }

    *needQueryMtu = ctx->needQueryMtu;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_MTU_QUERY */
#endif /* HITLS_TLS_PROTO_DATAGRAM && HITLS_BSL_UIO_UDP */

#ifdef HITLS_TLS_CONNECTION_INFO_NEGOTIATION
int32_t HITLS_GetClientVersion(const HITLS_Ctx *ctx, uint16_t *clientVersion)
{
    if (ctx == NULL || clientVersion == NULL) {
        return HITLS_NULL_INPUT;
    }
    *clientVersion = ctx->negotiatedInfo.clientVersion;
    return HITLS_SUCCESS;
}
#endif

#if defined(HITLS_TLS_CONFIG_STATE) && defined(HITLS_BSL_LOG)
const char *HITLS_GetStateString(uint32_t state)
{
    return HS_GetStateStr(state);
}
#endif

int32_t HITLS_DoHandShakeInternal(HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    if (ctx->isClient) {
        return HITLS_ConnectInternal(ctx);
    } else {
        return HITLS_AcceptInternal(ctx);
    }
}

int32_t HITLS_DoHandShake(HITLS_Ctx *ctx)
{
#ifdef HITLS_TLS_FEATURE_MODE_ASYNC
    HITLS_ASYNC_ARGS args = {0};
    args.ctx = ctx;
    args.op = HITLS_ASYNC_OP_DO_HANDSHAKE;
    return HITLS_AsyncRun(&args);
#else
    return HITLS_DoHandShakeInternal(ctx);
#endif
}

#ifdef HITLS_TLS_FEATURE_KEY_UPDATE
/* The updateType types are as follows: HITLS_UPDATE_NOT_REQUESTED (0), HITLS_UPDATE_REQUESTED (1) or
 * HITLS_KEY_UPDATE_REQ_END(255). The local end sends 1 and the peer end sends 0 to the local end. The local end sends 0
 * and the peer end does not send 0 to the local end.
 */
int32_t HITLS_KeyUpdate(HITLS_Ctx *ctx, uint32_t updateType)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    if (QUIC_TLS_IsMode(ctx)) {
        return HITLS_CONFIG_UNSUPPORT;
    }
#endif
    // Check whether the version is TLS1.3, whether the current status is transporting, and whether update is allowed.
    int32_t ret = HS_CheckKeyUpdateState(ctx, updateType);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ret = HS_Init(ctx);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15955, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
            "HS_Init fail when start keyupdate.", 0, 0, 0, 0);
        return ret;
    }
    ctx->keyUpdateType = updateType;
    ctx->isKeyUpdateRequest = true;
    if (updateType == HITLS_UPDATE_REQUESTED) {
        ctx->isWaitKeyUpdate = true;
    }
    // Successfully sendKeyUpdate. Set isKeyUpdateRequest to false and keyUpdateType to HITLS_KEY_UPDATE_REQ_END.
    ChangeConnState(ctx, CM_STATE_HANDSHAKING);
    HS_ChangeState(ctx, TRY_SEND_KEY_UPDATE);

    return HITLS_SUCCESS;
}

int32_t HITLS_GetKeyUpdateType(HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    if (ctx->isKeyUpdateRequest) {
        return (int32_t)ctx->keyUpdateType;
    }

    return HITLS_KEY_UPDATE_REQ_END;
}
#endif
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
static int32_t CheckRenegotiateValid(HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    bool isSupport = false;

    (void)HITLS_GetRenegotiationSupport(ctx, &isSupport);
    /* Renegotiation is disabled */
    if (!isSupport) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16071, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
            "forbid renegotiate.", 0, 0, 0, 0);
        return HITLS_CM_LINK_UNSUPPORT_SECURE_RENEGOTIATION;
    }

    /* If the version is (D)TLS1.3 or the current link does not support security renegotiation, the system returns. */
    if (IS_TLS13_FAMILY_CTX(ctx) || (!ctx->negotiatedInfo.isSecureRenegotiation)) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15953, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
            "unsupported renegotiate.", 0, 0, 0, 0);
        return HITLS_CM_LINK_UNSUPPORT_SECURE_RENEGOTIATION;
    }

    /* If the link is not established, renegotiation cannot be performed. */
    if ((ctx->state != CM_STATE_TRANSPORTING) && (ctx->state != CM_STATE_RENEGOTIATION)) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15954, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
            "please complete the link establishment first.", 0, 0, 0, 0);
        return HITLS_CM_LINK_UNESTABLISHED;
    }

    return HITLS_SUCCESS;
}

int32_t HITLS_Renegotiate(HITLS_Ctx *ctx)
{
    int32_t ret = CheckRenegotiateValid(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    if (ctx->negotiatedInfo.isRenegotiation) {
        /* If the current state is renegotiation, no change is made. */
        return HITLS_SUCCESS;
    }

    ctx->negotiatedInfo.isRenegotiation = true; /* Start renegotiation */

    if (ctx->hsCtx != NULL) {
#if defined(HITLS_TLS_PROTO_DTLS12) && defined(HITLS_BSL_UIO_UDP)
        /* The retransmission queue needs to be cleared in the dtls over UDP scenario. */
        REC_RetransmitListClean(ctx->recCtx);
#endif
        HS_DeInit(ctx);
    }

    ret = HS_Init(ctx);
    if (ret != HITLS_SUCCESS) {
        ctx->negotiatedInfo.isRenegotiation = false; /* renegotiation fails */
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15955, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
            "HS_Init fail when start renegotiate.", 0, 0, 0, 0);
        return ret;
    }

#ifdef HITLS_TLS_FEATURE_RECORD_SIZE_LIMIT
    ctx->negotiatedInfo.renegoRecordSizeLimit = ctx->negotiatedInfo.recordSizeLimit;
    ctx->negotiatedInfo.recordSizeLimit = 0;
    ret = REC_RecOutBufReSet(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif
    ctx->userRenego = true; /* renegotiation initiated by the local end */
    ctx->negotiatedInfo.renegotiationNum++;
    ChangeConnState(ctx, CM_STATE_RENEGOTIATION);
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_RENEGOTIATION */

#ifdef HITLS_TLS_FEATURE_PHA
int32_t HITLS_VerifyClientPostHandshake(HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    if (QUIC_TLS_IsMode(ctx)) {
        return HITLS_CONFIG_UNSUPPORT;
    }
#endif
    if (ctx->isClient) {
        return HITLS_INVALID_INPUT;
    }
    if (ctx->state != CM_STATE_TRANSPORTING || ctx->phaState != PHA_EXTENSION) {
        return HITLS_MSG_HANDLE_STATE_ILLEGAL;
    }
    ctx->phaState = PHA_PENDING;
    return HITLS_SUCCESS;
}
#endif
