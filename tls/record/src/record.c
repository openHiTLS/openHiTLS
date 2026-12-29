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
#include <string.h>
#include "bsl_sal.h"
#include "tls_binlog_id.h"
#include "bsl_log_internal.h"
#include "bsl_log.h"
#include "bsl_err_internal.h"
#include "hitls_error.h"
#include "hitls_config.h"
#include "rec.h"
#include "bsl_uio.h"
#include "rec_write.h"
#include "rec_read.h"
#include "rec_crypto.h"
#include "hs.h"
#include "hs_common.h"
#include "record.h"
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
#include "quic_tls_internal.h"
#endif
#ifdef HITLS_TLS_FEATURE_DTLS_CID
#include "dtls_cid.h"
#endif

#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
#define REC_TLS13_INNER_CONTENT_TYPE_LEN 1u
#endif

// Release RecStatesSuite
static void RecConnStatesDeinit(RecCtx *recordCtx)
{
    RecConnStateFree(recordCtx->readStates.currentState);
    RecConnStateFree(recordCtx->writeStates.currentState);
}

#if defined(HITLS_TLS_PROTO_DATAGRAM) && defined(HITLS_BSL_UIO_UDP)
static void RecCmpPmtu(const TLS_Ctx *ctx, uint32_t *recSize)
{
    if (IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask) &&
        BSL_UIO_GetUioChainTransportType(ctx->uio, BSL_UIO_UDP)) {
        uint32_t pmtuLimit = ctx->config.pmtu;
        /* If miniaturization is enabled in the dtls over udp scenario, the mtu size is used */
        *recSize = (*recSize > pmtuLimit) ? pmtuLimit : *recSize;
    }
}
#endif

#ifdef HITLS_TLS_FEATURE_MODE_RELEASE_BUFFERS
void RecTryFreeRecBuf(TLS_Ctx *ctx, bool isOut)
{
    RecCtx *recordCtx = (RecCtx *)ctx->recCtx;
    if (isOut) {
        if (recordCtx->outBuf != NULL && recordCtx->outBuf->start == recordCtx->outBuf->end) {
            RecBufFree(recordCtx->outBuf);
            recordCtx->outBuf = NULL;
        }
    } else {
        if (recordCtx->inBuf != NULL && recordCtx->inBuf->start == recordCtx->inBuf->end) {
            RecBufFree(recordCtx->inBuf);
            recordCtx->inBuf = NULL;
        }
    }
}
#endif

uint32_t REC_GetOutBufPendingSize(const TLS_Ctx *ctx)
{
    RecBuf *writeBuf = ctx->recCtx->outBuf;
    if (writeBuf == NULL) {
        return 0;
    }
    return writeBuf->start > writeBuf->end ? 0 : writeBuf->end - writeBuf->start;
}

int32_t RecIoBufInit(TLS_Ctx *ctx, RecCtx *recordCtx, bool isRead)
{
    RecBuf **ioBuf = isRead ? &recordCtx->inBuf : &recordCtx->outBuf;
    if (*ioBuf == NULL) {
        uint32_t initSize = RecGetInitBufferSize(ctx, isRead);
        if (isRead && ctx->config.tlsConfig.recInbufferSize != 0) {
            initSize = ctx->config.tlsConfig.recInbufferSize;
        }
        *ioBuf = RecBufNew(initSize);
        if (*ioBuf == NULL) {
            BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15532, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "Record: malloc fail.", 0, 0, 0, 0);
            return HITLS_MEMALLOC_FAIL;
        }
    }
    return HITLS_SUCCESS;
}

#if defined(HITLS_TLS_PROTO_DATAGRAM)
static uint32_t RecGetDtlsDefaultHeaderSize(const TLS_Ctx *ctx, bool isRead)
{
#ifndef HITLS_TLS_PROTO_DTLS13
    (void)ctx;
    (void)isRead;
#endif
    uint32_t recHeaderLen = REC_DTLS_RECORD_HEADER_LEN;
#ifdef HITLS_TLS_PROTO_DTLS13
    if (IS_DTLS13_CTX(ctx)) {
#ifdef HITLS_TLS_FEATURE_DTLS_CID
        uint32_t cidMaxLen = isRead ? HITLS_DTLS_CID_LOCAL_MAX_LEN : HITLS_DTLS_CID_PEER_MAX_LEN;
#else
        (void)isRead;
        uint32_t cidMaxLen = 0;
#endif
        uint32_t dtls13HeaderLen = REC_DTLS13_UNI_HEADER_LENGTH + cidMaxLen;
        return (dtls13HeaderLen > recHeaderLen) ? dtls13HeaderLen : recHeaderLen;
    }
#endif
    return recHeaderLen;
}
#endif

static uint32_t RecGetDefaultBufferSize(const TLS_Ctx *ctx, bool isDtls, bool isRead)
{
    (void)isDtls;
    (void)ctx;
    uint32_t recHeaderLen =
#if defined(HITLS_TLS_PROTO_DATAGRAM)
        isDtls ? RecGetDtlsDefaultHeaderSize(ctx, isRead) :
#endif
        REC_TLS_RECORD_HEADER_LEN;
    uint32_t overHead = REC_MAX_WRITE_ENCRYPTED_OVERHEAD;
    if (isRead) {
        overHead = REC_MAX_READ_ENCRYPTED_OVERHEAD;
    }
    return recHeaderLen + REC_MAX_PLAIN_TEXT_LENGTH + overHead;
}

static uint32_t RecGetReadBufferSize(const TLS_Ctx *ctx)
{
    uint32_t recSize = RecGetDefaultBufferSize(ctx, IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask), true);
    if (ctx->negotiatedInfo.recordSizeLimit != 0 &&
        ctx->negotiatedInfo.recordSizeLimit <= REC_MAX_PLAIN_TEXT_LENGTH) {
        recSize -= REC_MAX_PLAIN_TEXT_LENGTH - ctx->negotiatedInfo.recordSizeLimit;
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
        if (IS_TLS13_FAMILY_VERSION(GET_VERSION_FROM_CTX(ctx))) {
            recSize -= REC_TLS13_INNER_CONTENT_TYPE_LEN;
        }
#endif
    }
    return recSize;
}

static uint32_t RecGetWriteBufferSize(const TLS_Ctx *ctx)
{
    uint32_t recSize = RecGetDefaultBufferSize(ctx, IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask), false);
    uint32_t maxSendFragment =
#ifdef HITLS_TLS_FEATURE_MAX_SEND_FRAGMENT
    (uint32_t)ctx->config.tlsConfig.maxSendFragment == 0 ?
        REC_MAX_PLAIN_TEXT_LENGTH : (uint32_t)ctx->config.tlsConfig.maxSendFragment;
#else
    REC_MAX_PLAIN_TEXT_LENGTH;
#endif
    recSize -= REC_MAX_PLAIN_TEXT_LENGTH - maxSendFragment;
    if (ctx->negotiatedInfo.peerRecordSizeLimit != 0 && ctx->negotiatedInfo.peerRecordSizeLimit <= maxSendFragment) {
        recSize -= maxSendFragment - ctx->negotiatedInfo.peerRecordSizeLimit;
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
        if (IS_TLS13_FAMILY_CTX(ctx)) {
            recSize -= REC_TLS13_INNER_CONTENT_TYPE_LEN;
        }
#endif
    }
#if defined(HITLS_TLS_PROTO_DATAGRAM) && defined(HITLS_BSL_UIO_UDP)
    RecCmpPmtu(ctx, &recSize);
#endif
    return recSize;
}

uint32_t RecGetInitBufferSize(const TLS_Ctx *ctx, bool isRead)
{
    /* If the TLS protocol is used, there is no PMTU limit */
    return isRead ? RecGetReadBufferSize(ctx) : RecGetWriteBufferSize(ctx);
}

int32_t RecDerefBufList(TLS_Ctx *ctx)
{
    int32_t ret = RecBufListDereference(ctx->recCtx->appRecList);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    return RecBufListDereference(ctx->recCtx->hsRecList);
}

static int32_t InnerRecRead(TLS_Ctx *ctx, REC_Type recordType, uint8_t *data, uint32_t *readLen, uint32_t num)
{
    (void)recordType;
    (void)readLen;
#ifdef HITLS_TLS_CONFIG_STATE
    ctx->rwstate = HITLS_NOTHING;
#endif

#if defined(HITLS_TLS_PROTO_DATAGRAM)
    if (IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask)) {
        return DtlsRecordRead(ctx, recordType, data, readLen, num);
    }
#endif
#ifdef HITLS_TLS_PROTO_TLS
    return TlsRecordRead(ctx, recordType, data, readLen, num);
#else
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17294, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
        "internal exception occurs", 0, 0, 0, 0);
    return HITLS_INTERNAL_EXCEPTION;
#endif
}
static int32_t InnerRecWrite(TLS_Ctx *ctx, REC_Type recordType, const uint8_t *data, uint32_t num)
{
#ifdef HITLS_TLS_CONFIG_STATE
    ctx->rwstate = HITLS_NOTHING;
#endif
    if (ctx->recCtx->appSubmitted && ctx->recCtx->pendingRecordType == recordType) {
        return HITLS_SUCCESS;
    }

    uint32_t maxWriteSize;
    int32_t ret = REC_GetMaxWriteSize(ctx, &maxWriteSize);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17295, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "GetMaxWriteSize fail", 0, 0, 0, 0);
        return ret;
    }
    if (num > maxWriteSize) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15539, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "Record wrtie: plain length is too long.", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_REC_ERR_TOO_BIG_LENGTH);
        return HITLS_REC_ERR_TOO_BIG_LENGTH;
    }

#if defined(HITLS_TLS_PROTO_DATAGRAM)
    if (IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask)) {
        /* DTLS */
        return DtlsRecordWrite(ctx, recordType, data, num);
    }
#endif
#ifdef HITLS_TLS_PROTO_TLS
    return TlsRecordWrite(ctx, recordType, data, num);
#else
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17296, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
        "internal exception occurs", 0, 0, 0, 0);
    return HITLS_INTERNAL_EXCEPTION;
#endif
}

#ifdef HITLS_TLS_FEATURE_QUIC_TLS
static int32_t RecReadQuic(TLS_Ctx *ctx, REC_Type recordType, uint8_t *data, uint32_t *readLen, uint32_t num)
{
    QUIC_TLS_Ctx *quicTlsCtx = ctx->quicTlsCtx;
    /* Validate the level before using it to index the per-encryption-level input buffers. */
    if ((uint32_t)quicTlsCtx->readLevel >= QUIC_TLS_ENCRYPTION_LEVEL_COUNT) {
        return HITLS_INVALID_INPUT;
    }

    QUIC_TLS_InputBuffer *srcBuf = &quicTlsCtx->input[quicTlsCtx->readLevel];
    uint32_t available = srcBuf->length - srcBuf->offset;
    if (recordType == REC_TYPE_APP) {
        /*
         * QUIC application data bypasses TLS. An application read is only a probe used by the common transporting
         * state to discover buffered post-handshake CRYPTO data without consuming it.
         */
        *readLen = 0;
        if (available != 0) {
            ctx->recCtx->unexpectedMsgType = REC_TYPE_HANDSHAKE;
            return HITLS_REC_NORMAL_RECV_UNEXPECT_MSG;
        }
        return HITLS_REC_NORMAL_RECV_BUF_EMPTY;
    }
    /* Only TLS handshake messages are carried on QUIC CRYPTO streams. */
    if (recordType != REC_TYPE_HANDSHAKE) {
        BSL_ERR_PUSH_ERROR(HITLS_REC_ERR_RECV_UNEXPECTED_MSG);
        return HITLS_REC_ERR_RECV_UNEXPECTED_MSG;
    }

    if (available == 0) {
        *readLen = 0;
        return HITLS_REC_NORMAL_RECV_BUF_EMPTY;
    }

    uint32_t copyLen = available < num ? available : num;
    (void)memcpy(data, srcBuf->data + srcBuf->offset, copyLen);
    srcBuf->offset += copyLen;
    if (srcBuf->offset == srcBuf->length) {
        /* Reset both cursors after full consumption so QuicTlsBufferAppend can reuse the buffer from its start. */
        srcBuf->offset = 0;
        srcBuf->length = 0;
    }
    *readLen = copyLen;
    return HITLS_SUCCESS;
}

/* Route record-layer output to QUIC callbacks because QUIC protects TLS handshake bytes instead of TLS records. */
static int32_t RecWriteQuic(TLS_Ctx *ctx, REC_Type recordType, const uint8_t *data, uint32_t num)
{
    QUIC_TLS_Ctx *quicTlsCtx = ctx->quicTlsCtx;
    uint32_t callbackId;
    int32_t ret;
    switch (recordType) {
        case REC_TYPE_HANDSHAKE:
            callbackId = HITLS_QUIC_TLS_FUNC_ADD_HANDSHAKE_DATA;
            ret = quicTlsCtx->cbs.addHandshakeData((HITLS_Ctx *)ctx, quicTlsCtx->writeLevel, data, num, quicTlsCtx->callbackArg);
            if (ret == HITLS_SUCCESS) {
                /* One flight may contain several messages; flush it only at a handshake flight boundary. */
                quicTlsCtx->flightPending = true;
            }
            break;
        case REC_TYPE_ALERT:
            /* 2: A TLS alert payload contains two bytes: the alert level and the alert description. */
            if (data == NULL || num < 2u) {
                return HITLS_REC_ERR_RECV_UNEXPECTED_MSG;
            }
            callbackId = HITLS_QUIC_TLS_FUNC_SEND_ALERT;
            /* 1: The alert description is the second byte, following the alert level. */
            ret = quicTlsCtx->cbs.sendAlert((HITLS_Ctx *)ctx, quicTlsCtx->writeLevel, data[1], quicTlsCtx->callbackArg);
            break;
        case REC_TYPE_CHANGE_CIPHER_SPEC:
            /* TLS 1.3 compatibility CCS records are not sent on QUIC CRYPTO streams. */
            return HITLS_SUCCESS;
        default:
            BSL_ERR_PUSH_ERROR(HITLS_REC_ERR_RECV_UNEXPECTED_MSG);
            return HITLS_REC_ERR_RECV_UNEXPECTED_MSG;
    }
    if (ret != HITLS_SUCCESS) {
        return QUIC_TLS_CallbackFailed(callbackId, ret);
    }
    return HITLS_SUCCESS;
}
#endif

static int32_t RecConnStatesInit(TLS_Ctx *ctx, RecCtx *recordCtx)
{
    (void)ctx;
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    /* Bind transport-specific I/O once so REC_Read and REC_Write use the same callback dispatch for every mode. */
    if (QUIC_TLS_IsMode(ctx)) {
        recordCtx->recRead = RecReadQuic;
        recordCtx->recWrite = RecWriteQuic;
    } else
#endif
    {
        recordCtx->recRead = InnerRecRead;
        recordCtx->recWrite = InnerRecWrite;
    }
    recordCtx->readStates.currentState = RecConnStateNew();
    if (recordCtx->readStates.currentState == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17297, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "StateNew fail", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
        return HITLS_MEMALLOC_FAIL;
    }

    recordCtx->writeStates.currentState = RecConnStateNew();
    if (recordCtx->writeStates.currentState == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17298, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "StateNew fail", 0, 0, 0, 0);
        RecConnStateFree(recordCtx->readStates.currentState);
        recordCtx->readStates.currentState = NULL;
        BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
        return HITLS_MEMALLOC_FAIL;
    }
    return HITLS_SUCCESS;
}

static int32_t RecBufInit(TLS_Ctx *ctx, RecCtx *newRecCtx)
{
#ifdef HITLS_TLS_FEATURE_MODE_RELEASE_BUFFERS
    if ((ctx->config.tlsConfig.modeSupport & HITLS_MODE_RELEASE_BUFFERS) == 0) {
#endif
        int32_t ret = RecIoBufInit(ctx, newRecCtx, true);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
        ret = RecIoBufInit(ctx, newRecCtx, false);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
#ifdef HITLS_TLS_FEATURE_MODE_RELEASE_BUFFERS
    }
#endif
    newRecCtx->hsRecList = RecBufListNew();
    newRecCtx->appRecList = RecBufListNew();
    if (newRecCtx->hsRecList == NULL || newRecCtx->appRecList == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17299, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "BufListNew fail", 0, 0, 0, 0);
        return HITLS_MEMALLOC_FAIL;
    }
    return HITLS_SUCCESS;
}

static void RecDeInit(RecCtx *recordCtx)
{
    RecBufFree(recordCtx->outBuf);
    RecBufFree(recordCtx->inBuf);
    RecBufListFree(recordCtx->hsRecList);
    RecBufListFree(recordCtx->appRecList);

    RecConnStatesDeinit(recordCtx);
    RecConnStateFree(recordCtx->readStates.pendingState);
    RecConnStateFree(recordCtx->writeStates.pendingState);
    RecConnStateFree(recordCtx->readStates.outdatedState);
    RecConnStateFree(recordCtx->writeStates.outdatedState);

#if defined(HITLS_TLS_PROTO_DATAGRAM)
    UnprocessedMsgListDeinit(&recordCtx->UnprocessedMsgList);
#endif
#if defined(HITLS_TLS_PROTO_DATAGRAM) && defined(HITLS_BSL_UIO_UDP)
    REC_RetransmitListClean(recordCtx);
#endif
#ifdef HITLS_TLS_PROTO_DTLS13
    BSL_SAL_FREE(recordCtx->ackList.records);
    BSL_SAL_FREE(recordCtx->retransAckList.records);
#endif
}

int32_t REC_RecOutBufReSet(TLS_Ctx *ctx)
{
    RecCtx *recCtx = ctx->recCtx;
    return RecBufResize(recCtx->outBuf, RecGetWriteBufferSize(ctx));
}

int32_t REC_Init(TLS_Ctx *ctx)
{
    if (ctx == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17300, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "ctx null", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }

    if (ctx->recCtx != NULL) {
        return HITLS_SUCCESS;
    }

    RecCtx *newRecCtx = (RecCtx *)BSL_SAL_Calloc(1, sizeof(RecCtx));
    if (newRecCtx == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15531, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "Record: malloc fail.", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
        return HITLS_MEMALLOC_FAIL;
    }
#if defined(HITLS_TLS_PROTO_DATAGRAM)
    UnprocessedMsgListInit(&newRecCtx->UnprocessedMsgList);
#endif
#if defined(HITLS_TLS_PROTO_DATAGRAM) && defined(HITLS_BSL_UIO_UDP)
    BSL_LIST_INIT(&newRecCtx->retransmitList.head);
#endif
    int32_t ret = RecBufInit(ctx, newRecCtx);
    if (ret != HITLS_SUCCESS) {
        goto err;
    }

    ret = RecConnStatesInit(ctx, newRecCtx);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15534, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "Record: init connect state fail.", 0, 0, 0, 0);
        goto err;
    }

    ctx->recCtx = newRecCtx;
    return HITLS_SUCCESS;
err:
    RecDeInit(newRecCtx);
    BSL_SAL_FREE(newRecCtx);
    return ret;
}

void REC_DeInit(TLS_Ctx *ctx)
{
    if (ctx != NULL && ctx->recCtx != NULL) {
        RecCtx *recordCtx = (RecCtx *)ctx->recCtx;
        RecDeInit(recordCtx);
        BSL_SAL_FREE(ctx->recCtx);
    }
}

#ifdef HITLS_TLS_PROTO_TLS13_FAMILY
void REC_SetEarlyDataDiscard(TLS_Ctx *ctx, bool enable)
{
    if (ctx == NULL || ctx->recCtx == NULL) {
        return;
    }
    ctx->recCtx->discardEarlyData = enable;
    ctx->recCtx->earlyDataDiscardBytes = 0;
}
#endif /* HITLS_TLS_PROTO_TLS13_FAMILY */

bool REC_ReadHasPending(const TLS_Ctx *ctx)
{
    if ((ctx == NULL) || (ctx->recCtx == NULL)) {
        return false;
    }

    RecCtx *recordCtx = (RecCtx *)ctx->recCtx;
    RecBuf *inBuf = recordCtx->inBuf;

    if (inBuf == NULL) {
        return false;
    }

    if (inBuf->end != inBuf->start) {
        return true;
    }

    return false;
}

int32_t REC_Read(TLS_Ctx *ctx, REC_Type recordType, uint8_t *data, uint32_t *readLen, uint32_t num)
{
    if ((ctx == NULL) || (ctx->recCtx == NULL) || (data == NULL) || (ctx->alertCtx == NULL)) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15535, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                              "Record: input invalid parameter.", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_INTERNAL_EXCEPTION);
        return HITLS_INTERNAL_EXCEPTION;
    }
    return ctx->recCtx->recRead(ctx, recordType, data, readLen, num);
}

int32_t REC_Write(TLS_Ctx *ctx, REC_Type recordType, const uint8_t *data, uint32_t num)
{
    if ((ctx == NULL) || (ctx->recCtx == NULL) ||
        (num != 0 && data == NULL) ||
        (num == 0 && recordType != REC_TYPE_APP)) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15537, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "Record write: input null pointer.", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    int32_t ret = ctx->recCtx->recWrite(ctx, recordType, data, num);
#ifdef HITLS_TLS_FEATURE_MTU_QUERY
    if (ret != HITLS_SUCCESS) {
        if (!BSL_UIO_GetUioChainTransportType(ctx->uio, BSL_UIO_UDP)) {
            return ret;
        }
        bool exceeded = false;
        (void)BSL_UIO_Ctrl(ctx->uio, BSL_UIO_UDP_MTU_EXCEEDED, sizeof(bool), &exceeded);
        if (exceeded) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17362, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "Record write: get EMSGSIZE error.", 0, 0, 0, 0);
            ctx->needQueryMtu = true;
        }
    }
#endif /* HITLS_TLS_FEATURE_MTU_QUERY */
    return ret;
}

#if defined(HITLS_TLS_PROTO_DATAGRAM) && defined(HITLS_BSL_UIO_UDP)
void REC_ActiveOutdatedWriteState(TLS_Ctx *ctx)
{
    RecCtx *recCtx = (RecCtx *)ctx->recCtx;
    RecConnStates *writeStates = &recCtx->writeStates;
    writeStates->pendingState = writeStates->currentState;
    writeStates->currentState = writeStates->outdatedState;
    writeStates->outdatedState = NULL;
}

void REC_DeActiveOutdatedWriteState(TLS_Ctx *ctx)
{
    RecCtx *recCtx = (RecCtx *)ctx->recCtx;
    RecConnStates *writeStates = &recCtx->writeStates;
    writeStates->outdatedState = writeStates->currentState;
    writeStates->currentState = writeStates->pendingState;
    writeStates->pendingState = NULL;
}
#endif /* HITLS_TLS_PROTO_DATAGRAM && HITLS_BSL_UIO_UDP */

static void FreeDataAndState(RecConnSuitInfo *clientSuitInfo, RecConnSuitInfo *serverSuitInfo,
    RecConnState *readState, RecConnState *writeState)
{
    BSL_SAL_CleanseData((void *)clientSuitInfo, sizeof(RecConnSuitInfo));
    BSL_SAL_CleanseData((void *)serverSuitInfo, sizeof(RecConnSuitInfo));
    RecConnStateFree(readState);
    RecConnStateFree(writeState);
}

int32_t REC_InitPendingState(const TLS_Ctx *ctx, const REC_SecParameters *param)
{
    if (ctx == NULL || ctx->recCtx == NULL || param == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_INTERNAL_EXCEPTION);
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_INTERNAL_EXCEPTION, BINLOG_ID15540, "Record: ctx null");
    }

    int32_t ret = HITLS_MEMALLOC_FAIL;
    RecCtx *recordCtx = (RecCtx *)ctx->recCtx;
    RecConnSuitInfo clientSuitInfo = {0};
    RecConnSuitInfo serverSuitInfo = {0};
    bool isCbcCipher;
    RecConnSuitInfo *out = NULL;
    RecConnSuitInfo *in = NULL;

    RecConnState *readState = RecConnStateNew();
    RecConnState *writeState = RecConnStateNew();
    if (readState == NULL || writeState == NULL) {
        (void)RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID17301, "StateNew fail");
        goto err;
    }

    /* 1.Generate a secret */
    ret = RecConnKeyBlockGen(LIBCTX_FROM_CTX(ctx), ATTRIBUTE_FROM_CTX(ctx),
        param, &clientSuitInfo, &serverSuitInfo);
    if (ret != HITLS_SUCCESS) {
        (void)RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID17302, "KeyBlockGen fail");
        goto err;
    }

    /* 2.Set the corresponding read/write pending state */
    out = (param->isClient == true) ? &clientSuitInfo : &serverSuitInfo;
    in = (param->isClient == true) ? &serverSuitInfo : &clientSuitInfo;
    ret = RecConnStateSetCipherInfo(writeState, out);
    if (ret != HITLS_SUCCESS) {
        (void)RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID17303, "SetCipherInfo fail");
        goto err;
    }
    ret = RecConnStateSetCipherInfo(readState, in);
    if (ret != HITLS_SUCCESS) {
        (void)RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID17304, "SetCipherInfo fail");
        goto err;
    }
    isCbcCipher = ctx->negotiatedInfo.cipherSuiteInfo.cipherType == HITLS_CBC_CIPHER;
    readState->isEncryptThenMac = ctx->negotiatedInfo.isEncryptThenMac && isCbcCipher;
    writeState->isEncryptThenMac = ctx->negotiatedInfo.isEncryptThenMac && isCbcCipher;

    /* Clear sensitive information */
    FreeDataAndState(&clientSuitInfo, &serverSuitInfo,
        recordCtx->readStates.pendingState, recordCtx->writeStates.pendingState);
    recordCtx->readStates.pendingState = readState;
    recordCtx->writeStates.pendingState = writeState;
    return HITLS_SUCCESS;
err:
    /* Clear sensitive information */
    FreeDataAndState(&clientSuitInfo, &serverSuitInfo, readState, writeState);
    BSL_ERR_PUSH_ERROR(ret);
    return ret;
}

#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
int32_t REC_TLS13InitPendingState(const TLS_Ctx *ctx, const REC_SecParameters *param, bool isOut)
{
    if (ctx == NULL || ctx->recCtx == NULL || param == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15542, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "Record: ctx null", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_INTERNAL_EXCEPTION);
        return HITLS_INTERNAL_EXCEPTION;
    }

    RecCtx *recordCtx = (RecCtx *)ctx->recCtx;
    RecConnSuitInfo suitInfo = {0};
    RecConnState *state = RecConnStateNew();
    if (state == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17305, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "StateNew fail", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
        return HITLS_MEMALLOC_FAIL;
    }

    /* 1.Generate a secret */
    int32_t ret = RecTLS13ConnKeyBlockGen(ctx, param, &suitInfo);
    if (ret != HITLS_SUCCESS) {
        BSL_SAL_CleanseData((void *)&suitInfo, sizeof(RecConnSuitInfo));
        RecConnStateFree(state);
        return ret;
    }

    /* 2.Set the corresponding read/write pending state */
    RecConnStates *curState = NULL;
    if (isOut) {
        curState = &(recordCtx->writeStates);
    }  else {
        curState = &(recordCtx->readStates);
    }

    ret = RecConnStateSetCipherInfo(state, &suitInfo);
    BSL_SAL_CleanseData((void *)&suitInfo, sizeof(RecConnSuitInfo));
    if (ret != HITLS_SUCCESS) {
        RecConnStateFree(state);
        return ret;
    }

    RecConnStateFree(curState->pendingState);
    curState->pendingState = state;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_PROTO_TLS13_FAMILY */

bool REC_HasBufferedHsData(const TLS_Ctx *ctx)
{
    if (ctx == NULL || ctx->recCtx == NULL) {
        return false;
    }

    const RecCtx *recordCtx = (const RecCtx *)ctx->recCtx;
    if (recordCtx->hsRecList != NULL && !RecBufListEmpty(recordCtx->hsRecList)) {
        return true;
    }
#if defined(HITLS_TLS_PROTO_DATAGRAM)
    if (!HS_ReassQueueIsEmpty(ctx)) {
        return true;
    }
#endif
    return false;
}

int32_t REC_ActivePendingState(TLS_Ctx *ctx, bool isOut)
{
    RecCtx *recordCtx = (RecCtx *)ctx->recCtx;

    if (!isOut) {
#if defined(HITLS_TLS_PROTO_DATAGRAM)
        if (IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask)) {
            /* Datagram: cached data belongs to the old epoch, discard it and continue. */
            if (REC_HasBufferedHsData(ctx)) {
                BSL_LIST_DeleteAll(recordCtx->hsRecList, (void (*)(void *))RecBufFree);
                HS_ReassQueueClear(ctx);
            }
        } else
#endif
        if (REC_HasBufferedHsData(ctx)) {
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_UNEXPECTED_MESSAGE);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17383, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "Record: read key change not on record boundary.", 0, 0, 0, 0);
            BSL_ERR_PUSH_ERROR(HITLS_REC_ERR_NOT_ON_RECORD_BOUNDARY);
            return HITLS_REC_ERR_NOT_ON_RECORD_BOUNDARY;
        }
    }

    RecConnStates *states = (isOut == true) ? &recordCtx->writeStates : &recordCtx->readStates;

    if (states->pendingState == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15543, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "Record: pending state should not be null.", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_INTERNAL_EXCEPTION);
        return HITLS_INTERNAL_EXCEPTION;
    }

    RecConnStateFree(states->outdatedState);
    states->outdatedState = NULL;
    if (IS_SUPPORT_STREAM(ctx->config.tlsConfig.originVersionMask)) {
        RecConnStateFree(states->currentState);
    } else {
        states->outdatedState = states->currentState;
    }
    states->currentState = states->pendingState;
    states->pendingState = NULL;
    RecConnSetSeqNum(states->currentState, 0);

#if defined(HITLS_TLS_PROTO_DATAGRAM)
    if (IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask)) {
        if (isOut) {
            if (ctx->negotiatedInfo.version == HITLS_VERSION_DTLS13 && recordCtx->writeEpoch == 0) {
                recordCtx->writeEpoch = 2;
            } else {
                ++recordCtx->writeEpoch;
            }
            RecConnSetEpoch(states->currentState, recordCtx->writeEpoch);
        } else {
            if (ctx->negotiatedInfo.version == HITLS_VERSION_DTLS13 && recordCtx->readEpoch == 0) {
                recordCtx->readEpoch = 2;
            } else {
                ++recordCtx->readEpoch;
            }
            RecConnSetEpoch(states->currentState, recordCtx->readEpoch);
#if defined(HITLS_TLS_PROTO_DTLS12) && defined(HITLS_BSL_UIO_UDP) && defined(HITLS_TLS_FEATURE_ANTI_REPLAY)
            RecAntiReplayReset(&states->currentState->window);
#endif
        }
    }
#endif /* HITLS_TLS_PROTO_DATAGRAM */

    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15544, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
        "Record: active pending state.", 0, 0, 0, 0);
    return HITLS_SUCCESS;
}

static uint32_t REC_GetRecordSizeLimitWriteLen(const TLS_Ctx *ctx)
{
    uint32_t defaultLen =
#ifdef HITLS_TLS_FEATURE_MAX_SEND_FRAGMENT
    (uint32_t)ctx->config.tlsConfig.maxSendFragment == 0 ?
        REC_MAX_PLAIN_TEXT_LENGTH : (uint32_t)ctx->config.tlsConfig.maxSendFragment;
#else
    REC_MAX_PLAIN_TEXT_LENGTH;
#endif
    if (ctx->negotiatedInfo.recordSizeLimit != 0 && ctx->negotiatedInfo.peerRecordSizeLimit <= defaultLen) {
        defaultLen = ctx->negotiatedInfo.peerRecordSizeLimit;
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
        if (IS_TLS13_FAMILY_CTX(ctx)) {
            defaultLen -= REC_TLS13_INNER_CONTENT_TYPE_LEN;
        }
#endif
    }
    return defaultLen;
}

#if defined(HITLS_TLS_PROTO_DATAGRAM) && defined(HITLS_BSL_UIO_UDP)
static int32_t ChangeBufferSize(TLS_Ctx *ctx)
{
    int32_t ret = HITLS_SUCCESS;

    if (ctx->bUio == NULL) {
        ctx->mtuModified = false;
        return HITLS_SUCCESS;
    }

    uint32_t bufferLen = (uint32_t)ctx->config.pmtu;
    if (IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask) &&
        BSL_UIO_GetUioChainTransportType(ctx->uio, BSL_UIO_UDP)) {
        ret = BSL_UIO_Ctrl(ctx->bUio, BSL_UIO_SET_BUFFER_SIZE, sizeof(uint32_t), &bufferLen);
        if (ret != BSL_SUCCESS) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17363, BSL_LOG_LEVEL_FATAL, BSL_LOG_BINLOG_TYPE_RUN,
                "SET_BUFFER_SIZE fail, ret %d", ret, 0, 0, 0);
            BSL_ERR_PUSH_ERROR(HITLS_UIO_FAIL);
            return HITLS_UIO_FAIL;
        }
    }
    ctx->mtuModified = false;
    return HITLS_SUCCESS;
}

int32_t REC_QueryMtu(TLS_Ctx *ctx)
{
    if (!BSL_UIO_GetUioChainTransportType(ctx->uio, BSL_UIO_UDP)) {
        return HITLS_SUCCESS;
    }

    uint16_t originMtu = ctx->config.pmtu;
    if (ctx->config.linkMtu > 0) {
        uint8_t overhead = 0;
        (void)BSL_UIO_Ctrl(ctx->uio, BSL_UIO_UDP_GET_MTU_OVERHEAD, sizeof(uint8_t), &overhead);
        ctx->config.pmtu = ctx->config.linkMtu - (uint16_t)overhead;
        ctx->config.linkMtu = 0;
    }
#ifdef HITLS_TLS_FEATURE_MTU_QUERY
    if (ctx->needQueryMtu && !ctx->config.tlsConfig.noQueryMtu) {
        uint32_t mtu = 0;
        int32_t ret = BSL_UIO_Ctrl(ctx->uio, BSL_UIO_UDP_QUERY_MTU, sizeof(uint32_t), &mtu);
        if (ret != BSL_SUCCESS) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17364, BSL_LOG_LEVEL_FATAL, BSL_LOG_BINLOG_TYPE_RUN,
                "UIO_Ctrl fail, ret %d", ret, 0, 0, 0);
            BSL_ERR_PUSH_ERROR(HITLS_UIO_FAIL);
            return HITLS_UIO_FAIL;
        }

        uint8_t overhead = 0;
        (void)BSL_UIO_Ctrl(ctx->uio, BSL_UIO_UDP_GET_MTU_OVERHEAD, sizeof(uint8_t), &overhead);
        uint16_t minMtu = DTLS_MIN_MTU - (uint16_t)overhead;
        mtu = mtu > UINT16_MAX ? UINT16_MAX : mtu;
        ctx->config.pmtu = ((uint16_t)mtu < minMtu) ? minMtu : (uint16_t)mtu;
    }
    ctx->needQueryMtu = false;
#endif /* HITLS_TLS_FEATURE_MTU_QUERY */
    if (ctx->config.pmtu != originMtu || ctx->mtuModified) {
        return ChangeBufferSize(ctx);
    }

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_PROTO_DATAGRAM && HITLS_BSL_UIO_UDP */

int32_t REC_GetMaxWriteSize(const TLS_Ctx *ctx, uint32_t *len)
{
    if (ctx == NULL || ctx->recCtx == NULL || len == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15545, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "Record: input null pointer.",
            0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }

    *len = REC_GetRecordSizeLimitWriteLen(ctx);
#if defined(HITLS_TLS_PROTO_DATAGRAM) && defined(HITLS_BSL_UIO_UDP)
    uint32_t mtuLen = 0;
    int32_t ret = REC_GetMaxDataMtu(ctx, &mtuLen);
    if (ret == HITLS_SUCCESS) {
        *len = (*len > mtuLen) ? mtuLen : *len;
    }
    if (ret != HITLS_UIO_IO_TYPE_ERROR) {
        return ret;
    }
#endif /* HITLS_TLS_PROTO_DATAGRAM && HITLS_BSL_UIO_UDP */
    return HITLS_SUCCESS;
}

#if defined(HITLS_TLS_PROTO_DATAGRAM) && defined(HITLS_BSL_UIO_UDP)
int32_t REC_GetMaxDataMtu(const TLS_Ctx *ctx, uint32_t *len)
{
    bool isUdp = false;
    RecCtx *recordCtx = (RecCtx *)ctx->recCtx;
    RecConnState *currentState = recordCtx->writeStates.currentState;
    uint32_t overHead;
    BSL_UIO *uio = ctx->uio;
    while (uio != NULL) {
        if (BSL_UIO_GetUioChainTransportType(uio, BSL_UIO_UDP)) {
            isUdp = true;
            break;
        }
        uio = BSL_UIO_Next(uio);
    }
    if (!isUdp) {
        /* In non-UDP scenarios, there is no PMTU limit */
        return HITLS_UIO_IO_TYPE_ERROR;
    }

    /* In UDP scenarios, handshake packets and application data packets with miniaturization enabled have the MTU limit
     */
    uint32_t protectedPlainOverhead = 0;
    uint32_t headerLen = REC_DTLS_RECORD_HEADER_LEN;
#ifdef HITLS_TLS_PROTO_DTLS13
    if (ctx->negotiatedInfo.version == HITLS_VERSION_DTLS13 && currentState->suiteInfo != NULL) {
        uint8_t cidLen = 0;
#ifdef HITLS_TLS_FEATURE_DTLS_CID
        cidLen = ctx->negotiatedInfo.peerCidEntry.cidLen;
#endif
        /* unified header: 1B firstByte + 2B SN + 2B length + CID */
        headerLen = 1u + 2u + 2u + cidLen;
        protectedPlainOverhead = REC_TLS13_INNER_CONTENT_TYPE_LEN;
    }
#endif
    uint32_t encryptLen = RecGetCryptoFuncs(currentState->suiteInfo)->calCiphertextLen(
        ctx, currentState->suiteInfo, protectedPlainOverhead, false);
    overHead = headerLen + encryptLen;
    if (ctx->config.pmtu <= overHead) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17306, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "pmtu too small", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_REC_PMTU_TOO_SMALL);
        return HITLS_REC_PMTU_TOO_SMALL;
    }

    *len = ctx->config.pmtu - overHead;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_PROTO_DATAGRAM && HITLS_BSL_UIO_UDP */

REC_Type REC_GetUnexpectedMsgType(TLS_Ctx *ctx)
{
    return ctx->recCtx->unexpectedMsgType;
}

#ifdef HITLS_TLS_FEATURE_CUSTOM_REC_TYPE
bool REC_IsStandardType(uint8_t type)
{
    switch (type) {
        case 0:
        case REC_TYPE_CHANGE_CIPHER_SPEC:
        case REC_TYPE_ALERT:
        case REC_TYPE_HANDSHAKE:
        case REC_TYPE_APP:
            return true;
        default:
            return false;
    }
}
#endif /* HITLS_TLS_FEATURE_CUSTOM_REC_TYPE */
