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
#include "bsl_log_internal.h"
#include "tls_binlog_id.h"
#include "bsl_log.h"
#include "bsl_err_internal.h"
#include "hitls_error.h"
#include "hitls_type.h"
#include "tls.h"
#include "alert.h"
#include "app.h"
#include "conn_common.h"
#include "hs.h"
#include "hs_ctx.h"
#include "record.h"
#include "conn_async.h"
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
#include "quic_tls_internal.h"
#endif


int32_t HITLS_GetMaxWriteSize(const HITLS_Ctx *ctx, uint32_t *len)
{
    if (ctx == NULL || len == NULL) {
        return HITLS_NULL_INPUT;
    }

    return APP_GetMaxWriteSize(ctx, len);
}

static int32_t WriteEventInIdleState(HITLS_Ctx *ctx, const uint8_t *data, uint32_t dataLen, uint32_t *writeLen)
{
    (void)ctx;
    (void)data;
    (void)dataLen;
    (void)writeLen;
    return HITLS_CM_LINK_UNESTABLISHED;
}

static int32_t WriteRecordWithRetry(HITLS_Ctx *ctx, uint8_t recordType, const uint8_t *data, uint32_t dataLen,
                                    uint32_t *writeLen)
{
    int32_t ret;
    int32_t alertRet;

    do {
#if defined(HITLS_TLS_PROTO_DATAGRAM) && defined(HITLS_BSL_UIO_UDP)
        /* In UDP scenarios, the 2MSL timer expires */
        ret = HS_CheckAndProcess2MslTimeout(ctx);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
#endif
        ret = APP_Write(ctx, recordType, data, dataLen, writeLen);
        if (ret == HITLS_SUCCESS) {
            /* The message is sent successfully */
            break;
        }

        if (!ALERT_GetFlag(ctx)) {
            /* Failed to send a message but no alert is displayed */
            break;
        }
#ifdef HITLS_TLS_PROTO_DFX_ALERT_NUMBER
        if (ALERT_HaveExceeded(ctx, MAX_ALERT_COUNT)) {
            /* If multiple consecutive alerts exist, the link is abnormal and needs to be disconnected */
            ALERT_Send(ctx, ALERT_LEVEL_FATAL, ALERT_UNEXPECTED_MESSAGE);
        }
#endif
        alertRet = AlertEventProcess(ctx);
        if (alertRet != HITLS_SUCCESS) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16546, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "AlertEventProcess fail", 0, 0, 0, 0);
            /* If the alert fails to be sent, a response is returned to the user */
            return alertRet;
        }

        /* If fatal alert or close_notify has been processed, the link must be disconnected. */
        if (ctx->state == CM_STATE_ALERTED) {
            break;
        }
    } while (ret != HITLS_SUCCESS);

    return ret;
}

bool IsPartialWriteMode(const HITLS_Ctx *ctx)
{
#ifdef HITLS_TLS_FEATURE_MODE
    return (ctx->config.tlsConfig.modeSupport & HITLS_MODE_ENABLE_PARTIAL_WRITE) != 0;
#else
    /* Without the mode feature the field is never initialised nor copied, keep the historical single record
     * semantics instead of silently switching every caller to the full write loop. */
    (void)ctx;
    return true;
#endif
}

static int32_t WriteAppData(HITLS_Ctx *ctx, const uint8_t *data, uint32_t dataLen, uint32_t *writeLen)
{
    /* Partial write and datagram keep the single record semantics: at most one record is packed per call.
     * The mode cannot be switched while a write is in progress, see CheckPartialWriteSwitch(). */
    if (IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask) || IsPartialWriteMode(ctx)) {
        return WriteRecordWithRetry(ctx, REC_TYPE_APP, data, dataLen, writeLen);
    }
    int32_t ret;
    if (ctx->appWriteOffset == 0) {
        /* A new full write starts here, remember which buffer it belongs to. */
        ctx->appWriteData = data;
    }
    bool rejectMovedBuffer = true;
#ifdef HITLS_TLS_FEATURE_MODE_ACCEPT_MOVING_WRITE_BUFFER
    rejectMovedBuffer = (ctx->config.tlsConfig.modeSupport & HITLS_MODE_ACCEPT_MOVING_WRITE_BUFFER) == 0;
#endif
    /* The record layer detects a changed buffer only while a record is pending. When the write was interrupted
     * with nothing pending (for example by the KeyUpdate handling below), the recorded base buffer is the only
     * way to tell a retry from an unrelated write. */
    if ((rejectMovedBuffer && ctx->appWriteOffset != 0 && ctx->appWriteData != data) ||
        ctx->recCtx->pendingDataSize + ctx->appWriteOffset > dataLen) {
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        ctx->appWriteOffset = 0;
        ctx->appWriteData = NULL;
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17437, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "invalid full-write retry.", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_APP_ERR_WRITE_BAD_RETRY);
        (void)AlertEventProcess(ctx);
        return HITLS_APP_ERR_WRITE_BAD_RETRY;
    }
    while (ctx->appWriteOffset < dataLen) {
        uint32_t n = 0;
        ret = WriteRecordWithRetry(ctx, REC_TYPE_APP, data + ctx->appWriteOffset, dataLen - ctx->appWriteOffset, &n);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
        ctx->appWriteOffset += n;
        /* CheckEncryptionLimits may have scheduled an automatic KeyUpdate while this record was encrypted,
         * which switches the connection to CM_STATE_HANDSHAKING. If the remaining data is written without
         * driving that state, the old key would be used past its limit, so send the KeyUpdate first. The
         * progress is already recorded, so a busy I/O here resumes with the same parameters. */
        if (ctx->appWriteOffset < dataLen && GetConnState(ctx) == CM_STATE_HANDSHAKING) {
            ret = CommonEventInHandshakingState(ctx);
            if (ret != HITLS_SUCCESS) {
                return ret;
            }
        }
    }
    *writeLen = ctx->appWriteOffset;
    ctx->appWriteOffset = 0;
    ctx->appWriteData = NULL;
    return HITLS_SUCCESS;
}

static int32_t WriteEventInTransportingState(HITLS_Ctx *ctx, const uint8_t *data, uint32_t dataLen, uint32_t *writeLen)
{
    return WriteAppData(ctx, data, dataLen, writeLen);
}

static int32_t WriteEventInHandshakingState(HITLS_Ctx *ctx, const uint8_t *data, uint32_t dataLen, uint32_t *writeLen)
{
    // The link is being established. Therefore, the link establishment is triggered first. If the link is successfully
    // established, the message is directly sent.
    int32_t ret = CommonEventInHandshakingState(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    return WriteEventInTransportingState(ctx, data, dataLen, writeLen);
}

static int32_t WriteEventInRenegotiationState(HITLS_Ctx *ctx, const uint8_t *data, uint32_t dataLen, uint32_t *writeLen)
{
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
    int32_t ret;
    if (ctx->recCtx->pendingData != NULL && !ctx->recCtx->appSubmitted) {
        // Send the app data first.
        return WriteEventInTransportingState(ctx, data, dataLen, writeLen);
    }
    do {
        /* If an unexpected message is received, the system ignores the return value and continues to establish a link.
         * Otherwise, the system returns the return value to the user for processing */
        ret = CommonEventInRenegotiationState(ctx);
    } while (ret == HITLS_REC_NORMAL_RECV_UNEXPECT_MSG && ctx->state != CM_STATE_ALERTED);
    if (ret != HITLS_SUCCESS) {
        if (ctx->negotiatedInfo.isRenegotiation || (ret != HITLS_REC_NORMAL_RECV_BUF_EMPTY)) {
            /* If an error is returned during renegotiation, the error code must be sent to the user */
            return ret;
        }
        /* The scenario is that the HITLS server initiates renegotiation, but the peer end does not respond with the
         * client hello message. In this case,the app message needs to be sent to the peer end to prevent message
         * blocking
         */
    }

    return WriteEventInTransportingState(ctx, data, dataLen, writeLen);
#else
    (void)ctx;
    (void)data;
    (void)dataLen;
    (void)writeLen;
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15583, BSL_LOG_LEVEL_FATAL, BSL_LOG_BINLOG_TYPE_RUN,
        "invalid conn states %d", CM_STATE_RENEGOTIATION, NULL, NULL, NULL);
    return HITLS_INTERNAL_EXCEPTION;
#endif
}

static int32_t WriteEventInAlertedState(HITLS_Ctx *ctx, const uint8_t *data, uint32_t dataLen, uint32_t *writeLen)
{
    (void)ctx;
    (void)data;
    (void)dataLen;
    (void)writeLen;
    // Directly return a message indicating that the link status is abnormal.
    return HITLS_CM_LINK_FATAL_ALERTED;
}

#ifdef HITLS_TLS_PROTO_CLOSE_STATE
static int32_t WriteEventInClosedState(HITLS_Ctx *ctx, const uint8_t *data, uint32_t dataLen, uint32_t *writeLen)
{
    if ((ctx->shutdownState & HITLS_SENT_SHUTDOWN) == 0) {
        ALERT_CleanInfo(ctx);
        int32_t ret = WriteAppData(ctx, data, dataLen, writeLen);
        if (ret == HITLS_SUCCESS || ret == HITLS_REC_NORMAL_IO_BUSY) {
            return ret;
        }
        // There is no alert message to be processed.
        if (ALERT_GetFlag(ctx) == false) {
            return ret;
        }

        int32_t alertRet = AlertEventProcess(ctx);
        if (alertRet != HITLS_SUCCESS) {
            return alertRet;
        }
        return ret;
    }
    // Directly return a message indicating that the link status is abnormal.
    return HITLS_CM_LINK_CLOSED;
}
#endif

#ifdef HITLS_TLS_FEATURE_PHA
int32_t CommonCheckPostHandshakeAuth(TLS_Ctx *ctx)
{
    if (!ctx->isClient && ctx->phaState == PHA_PENDING && ctx->state == CM_STATE_TRANSPORTING) {
        ChangeConnState(ctx, CM_STATE_HANDSHAKING);
        return HS_CheckPostHandshakeAuth(ctx);
    }
    return HITLS_SUCCESS;
}
#endif
static int32_t HITLS_WritePreporcess(HITLS_Ctx *ctx)
{
    int32_t ret = HITLS_SUCCESS;
    /* Process the unsent alert message first, and then enter the corresponding state processing function based on the
     * processing result */
    if (GetConnState(ctx) == CM_STATE_ALERTING) {
        ret = CommonEventInAlertingState(ctx);
        if (ret != HITLS_SUCCESS) {
            /* If the alert message fails to be sent, the system returns the message to the user for processing */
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
#ifdef HITLS_TLS_PROTO_DTLS13
    ret = CommonCheckDtls13BufferedHandshake(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif
    return ret;
}

int32_t HITLS_WriteInternal(HITLS_Ctx *ctx, const uint8_t *data, uint32_t dataLen, uint32_t *writeLen)
{
    int32_t ret;
    if (ctx == NULL || data == NULL || dataLen == 0 || writeLen == NULL) {
        return HITLS_NULL_INPUT;
    }
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    if (QUIC_TLS_IsMode(ctx)) {
        return HITLS_CONFIG_UNSUPPORT;
    }
#endif
    ctx->allowAppOut = false;

    ret = HITLS_WritePreporcess(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    WriteEventProcess writeEventProcess[CM_STATE_END] = {
        WriteEventInIdleState,
        WriteEventInHandshakingState,
        WriteEventInTransportingState,
        WriteEventInRenegotiationState,
        NULL,
        WriteEventInAlertedState,
#ifdef HITLS_TLS_PROTO_CLOSE_STATE
        WriteEventInClosedState
#endif
    };

    if ((GetConnState(ctx) >= CM_STATE_END) || (GetConnState(ctx) == CM_STATE_ALERTING)) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16548, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "internal exception occurs", 0, 0, 0, 0);
        /* If the alert message is sent successfully, the system switches to another state. Otherwise, an internal
         * exception occurs */
        return HITLS_INTERNAL_EXCEPTION;
    }

    WriteEventProcess proc = writeEventProcess[GetConnState(ctx)];

    ret = proc(ctx, data, dataLen, writeLen);
    if (ret != HITLS_SUCCESS) {
        *writeLen = 0;
    }
#ifdef HITLS_TLS_PROTO_DTLS13
    if (ctx->negotiatedInfo.version == HITLS_VERSION_DTLS13 &&
        (ret == HITLS_SUCCESS || ret == HITLS_REC_NORMAL_IO_BUSY)) {
        (void)REC_Dtls13FlushAck(ctx);
    }
#endif
    return ret;
}

int32_t HITLS_Write(HITLS_Ctx *ctx, const uint8_t *data, uint32_t dataLen, uint32_t *writeLen)
{
#ifdef HITLS_TLS_FEATURE_MODE_ASYNC
    HITLS_ASYNC_ARGS args = {0};
    args.ctx = ctx;
    args.op = HITLS_ASYNC_OP_WRITE;
    args.param.write.data = data;
    args.param.write.dataLen = dataLen;
    args.param.write.writeLen = writeLen;
    return HITLS_AsyncRun(&args);
#else
    return HITLS_WriteInternal(ctx, data, dataLen, writeLen);
#endif
}

#ifdef HITLS_TLS_FEATURE_CUSTOM_REC_TYPE
int32_t HITLS_REC_Write(HITLS_Ctx *ctx, uint8_t type, const uint8_t *data, uint32_t dataLen, uint32_t *writeLen)
{
    if (ctx == NULL || data == NULL || dataLen == 0 || writeLen == NULL) {
        return HITLS_NULL_INPUT;
    }

    *writeLen = 0;
    if (REC_IsStandardType(type)) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16540, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "custom type conflicts with standard REC_Type", 0, 0, 0, 0);
        return HITLS_REC_ERR_INVALID_CUSTOM_TYPE;
    }

    if (GetConnState(ctx) != CM_STATE_TRANSPORTING) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16541, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "HITLS_REC_Write can only be invoked in the transporting state", 0, 0, 0, 0);
        return HITLS_MSG_HANDLE_STATE_ILLEGAL;
    }

    if (!IS_SUPPORT_TLCP(ctx->config.tlsConfig.originVersionMask)) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16542, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "HITLS_REC_Write can only be invoked in the TLCP protocol", 0, 0, 0, 0);
        return HITLS_REC_INVALID_PROTOCOL_VERSION;
    }

    return WriteRecordWithRetry(ctx, type, data, dataLen, writeLen);
}
#endif
