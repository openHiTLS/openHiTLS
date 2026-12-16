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
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
#ifdef HITLS_TLS_HOST_CLIENT
#include <stdint.h>
#include "tls_binlog_id.h"
#include "bsl_log_internal.h"
#include "bsl_log.h"
#include "bsl_err_internal.h"
#include "bsl_sal.h"
#include "hitls_error.h"
#include "tls.h"
#include "record.h"
#include "hs_ctx.h"
#include "hs_common.h"
#include "hs_extensions.h"
#include "hs_msg.h"
#include "hs_verify.h"
#include "alpn.h"
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
#include "quic_tls_internal.h"
#endif


typedef int32_t (*CheckEncryptedExtFunc)(TLS_Ctx *ctx, const EncryptedExtensions *eEMsg);
#ifdef HITLS_TLS_FEATURE_SNI
static int32_t Tls13ClientCheckServerName(TLS_Ctx *ctx, const EncryptedExtensions *eEMsg)
{
    if ((ctx->hsCtx->extFlag.haveServerName == false) && (eEMsg->haveServerName == true)) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSUPPORT_EXTENSION_TYPE);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16200, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "client did not send server_name but get extended server_name .", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_UNSUPPORTED_EXTENSION);
        return HITLS_MSG_HANDLE_UNSUPPORT_EXTENSION_TYPE;
    }

    /* Receive empty server_name extension */
    if ((ctx->hsCtx->extFlag.haveServerName == true) && (eEMsg->haveServerName == true)) {
        /* Not in session resumption and the client has previously sent the server_name extension */
        if (ctx->session == NULL && ctx->config.tlsConfig.serverName != NULL &&
            ctx->config.tlsConfig.serverNameSize > 0) {
            /* Indicates server negotiated the server_name extension in client successfully */
            ctx->negotiatedInfo.isSniStateOK = true;
            ctx->negotiatedInfo.serverNameSize = ctx->config.tlsConfig.serverNameSize;

            BSL_SAL_FREE(ctx->negotiatedInfo.serverName);
            ctx->negotiatedInfo.serverName =
                (uint8_t *)BSL_SAL_Dump(ctx->config.tlsConfig.serverName,
                    ctx->negotiatedInfo.serverNameSize * sizeof(uint8_t));
            if (ctx->negotiatedInfo.serverName == NULL) {
                BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17075, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                    "Dump fail", 0, 0, 0, 0);
                return HITLS_MEMCPY_FAIL;
            }
        }
    }

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_SNI */
#ifdef HITLS_TLS_FEATURE_RECORD_SIZE_LIMIT
static int32_t Tls13ClientCheckRecordSizeLimit(TLS_Ctx *ctx, const EncryptedExtensions *eEMsg)
{
    if (!ctx->hsCtx->extFlag.haveRecordSizeLimit && eEMsg->haveRecordSizeLimit) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16252, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "client did not send but get record size limit.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_UNSUPPORTED_EXTENSION);
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSUPPORT_EXTENSION_TYPE);
        return HITLS_MSG_HANDLE_UNSUPPORT_EXTENSION_TYPE;
    }

    if (ctx->hsCtx->extFlag.haveRecordSizeLimit && !eEMsg->haveRecordSizeLimit) {
        return HITLS_SUCCESS;
    }

    if (eEMsg->haveRecordSizeLimit) {
        uint16_t upperBound =
            (IS_TLS13_FAMILY_VERSION(ctx->negotiatedInfo.version) ? REC_MAX_PLAIN_LENGTH + 1 : REC_MAX_PLAIN_LENGTH);
        if (eEMsg->recordSizeLimit < 64u ||
            (eEMsg->recordSizeLimit > upperBound)) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_INVALID_RECORD_SIZE_LIMIT);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16250, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "The value of record size limit is invalid.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
            return HITLS_MSG_HANDLE_INVALID_RECORD_SIZE_LIMIT;
        }
        ctx->negotiatedInfo.recordSizeLimit = (ctx->config.tlsConfig.recordSizeLimit <= upperBound) ?
            ctx->config.tlsConfig.recordSizeLimit : upperBound;
        ctx->negotiatedInfo.peerRecordSizeLimit = eEMsg->recordSizeLimit;
    }
    return REC_RecOutBufReSet(ctx);
}
#endif

#ifdef HITLS_TLS_FEATURE_ALPN
static int32_t Tls13ClientCheckNegotiatedAlpn(TLS_Ctx *ctx, const EncryptedExtensions *eEMsg)
{
    return ClientCheckNegotiatedAlpn(
        ctx, eEMsg->haveSelectedAlpn, eEMsg->alpnSelected, eEMsg->alpnSelectedSize);
}
#endif

#ifdef HITLS_TLS_MTC
static int32_t Tls13ClientCheckMtc(TLS_Ctx *ctx, const EncryptedExtensions *eEMsg)
{
    /* Reject unsolicited, resumed, or non-TLS-1.3 trust_anchors extension */
    if (eEMsg->haveTrustAnchors &&
        (ctx->negotiatedInfo.version != HITLS_VERSION_TLS13 || !ctx->hsCtx->extFlag.haveTrustAnchors ||
            ctx->negotiatedInfo.isResume)) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSUPPORT_EXTENSION_TYPE);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_UNSUPPORTED_EXTENSION);
        return HITLS_MSG_HANDLE_UNSUPPORT_EXTENSION_TYPE;
    }

    if (ctx->negotiatedInfo.version == HITLS_VERSION_TLS13 &&
        ctx->hsCtx->extFlag.haveTrustAnchors && eEMsg->haveTrustAnchors) {
        ctx->negotiatedInfo.peerTrustAnchors = true;
        BSL_SAL_FREE(ctx->negotiatedInfo.peerTrustAnchorIds);
        ctx->negotiatedInfo.peerTrustAnchorIdsLen = 0;
        if (eEMsg->trustAnchorIds != NULL && eEMsg->trustAnchorIdsLen > 0) {
            ctx->negotiatedInfo.peerTrustAnchorIds =
                (uint8_t *)BSL_SAL_Dump(eEMsg->trustAnchorIds, eEMsg->trustAnchorIdsLen);
            if (ctx->negotiatedInfo.peerTrustAnchorIds == NULL) {
                BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
                return HITLS_MEMALLOC_FAIL;
            }
            ctx->negotiatedInfo.peerTrustAnchorIdsLen = eEMsg->trustAnchorIdsLen;
        }
    }

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_MTC */

static int32_t ClientCheckEncryptedExtensionsFlag(TLS_Ctx *ctx, const EncryptedExtensions *eEMsg)
{
    static const CheckEncryptedExtFunc EXT_INFO_LIST[] = {
#ifdef HITLS_TLS_FEATURE_SNI
        Tls13ClientCheckServerName,
#endif /* HITLS_TLS_FEATURE_SNI */
#ifdef HITLS_TLS_FEATURE_RECORD_SIZE_LIMIT
        Tls13ClientCheckRecordSizeLimit,
#endif
#ifdef HITLS_TLS_FEATURE_ALPN
        Tls13ClientCheckNegotiatedAlpn,
#endif
#ifdef HITLS_TLS_MTC
        Tls13ClientCheckMtc,
#endif
        NULL,
    };

    int32_t ret = HS_CheckReceivedExtension(ctx, ENCRYPTED_EXTENSIONS, eEMsg->extensionTypeMask,
                                            HS_EX_TYPE_TLS1_3_ALLOWED_OF_ENCRYPTED_EXTENSIONS);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    for (uint32_t i = 0; i < sizeof(EXT_INFO_LIST) / sizeof(EXT_INFO_LIST[0]); i++) {
        if (EXT_INFO_LIST[i] == NULL) {
            continue;
        }
        ret = EXT_INFO_LIST[i](ctx, eEMsg);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }

    return HITLS_SUCCESS;
}

#ifdef HITLS_TLS_FEATURE_QUIC_TLS
/* RFC 9001: the server must send QUIC transport parameters and an ALPN
 * extension with a selected protocol. */
static int32_t QuicTlsCheckEncryptedExtensions(TLS_Ctx *ctx,
    bool haveTransportParams, bool haveAlpn)
{
    if (!haveTransportParams) {
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_MISSING_EXTENSION);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17418, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "QUIC extension check failed; reason (1=local TP, 2=local ALPN, 3=peer TP, 4=peer ALPN)=%u, error=%d.",
            3u, HITLS_MSG_HANDLE_MISSING_EXTENSION, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_MISSING_EXTENSION);
        return HITLS_MSG_HANDLE_MISSING_EXTENSION;
    }
    if (!haveAlpn || ctx->negotiatedInfo.alpnSelected == NULL || ctx->negotiatedInfo.alpnSelectedSize == 0) {
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_NO_APPLICATION_PROTOCOL);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17418, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "QUIC extension check failed; reason (1=local TP, 2=local ALPN, 3=peer TP, 4=peer ALPN)=%u, error=%d.",
            4u, HITLS_MSG_HANDLE_ALPN_PROTOCOL_NO_MATCH, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_ALPN_PROTOCOL_NO_MATCH);
        return HITLS_MSG_HANDLE_ALPN_PROTOCOL_NO_MATCH;
    }
    return HITLS_SUCCESS;
}

/* Store an owned copy of the peer transport parameters from EncryptedExtensions. */
static int32_t QuicTlsStorePeerTransportParams(TLS_Ctx *ctx, const uint8_t *params, uint32_t paramsLen)
{
    uint8_t *copy = NULL;
    if (paramsLen != 0) {
        copy = (uint8_t *)BSL_SAL_Dump(params, paramsLen);
        if (copy == NULL) {
            return HITLS_MEMALLOC_FAIL;
        }
    }
    BSL_SAL_FREE(ctx->quicTlsCtx->peerTransportParams);
    ctx->quicTlsCtx->peerTransportParams = copy;
    ctx->quicTlsCtx->peerTransportParamsLen = paramsLen;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_QUIC_TLS */

int32_t Tls13ClientRecvEncryptedExtensionsProcess(TLS_Ctx *ctx, const HS_Msg *msg)
{
    int32_t ret;

    const EncryptedExtensions *eEMsg = &msg->body.encryptedExtensions;
    // Process the extension.
    ret = ClientCheckEncryptedExtensionsFlag(ctx, eEMsg);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    if (QUIC_TLS_IsMode(ctx)) {
        ret = QuicTlsCheckEncryptedExtensions(ctx,
            eEMsg->haveQuicTlsTransportParams,
            eEMsg->haveSelectedAlpn);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
        ret = QuicTlsStorePeerTransportParams(ctx, eEMsg->quicTransportParams, eEMsg->quicTransportParamsLen);
        if (ret != HITLS_SUCCESS) {
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
            return ret;
        }
    }
#endif

    /* 1. PSK_ONLY and PSK_WITH_DHE proceed directly to server Finished verification.
     * 2. Both certificate modes, including mode 8, must receive the certificate flight first.
     */
    if (!HS_IsTls13CertAuthMode(ctx->negotiatedInfo.tls13BasicKeyExMode)) {
        ret = VERIFY_Tls13CalcVerifyData(ctx, false);
        if (ret != HITLS_SUCCESS) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15856, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "client calculate server finished data error.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
            return ret;
        }

        return HS_ChangeState(ctx, TRY_RECV_FINISH);
    }

    return HS_ChangeState(ctx, TRY_RECV_CERTIFICATE_REQUEST);
}
#endif /* HITLS_TLS_HOST_CLIENT */
#endif /* HITLS_TLS_PROTO_TLS13_FAMILY */
