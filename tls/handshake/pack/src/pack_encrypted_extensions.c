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
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY) && defined(HITLS_TLS_HOST_SERVER)
#include <stdint.h>
#include "tls_binlog_id.h"
#include "bsl_log_internal.h"
#include "bsl_log.h"
#include "bsl_err_internal.h"
#include "hitls_error.h"
#include "tls.h"
#include "hs_ctx.h"
#ifdef HITLS_TLS_MTC
#include "cert_mgr.h"
#endif
#include "hs_extensions.h"
#include "pack_common.h"
#include "pack_extensions.h"
#include "custom_extensions.h"
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
#include "quic_tls_internal.h"
#endif

static int32_t PackEncryptedSupportedGroups(const TLS_Ctx *ctx, PackPacket *pkt)
{
    const TLS_Config *config = &(ctx->config.tlsConfig);

    if (config->groupsSize == 0 || config->groups == NULL) {
        return HITLS_SUCCESS;
    }

    /* Calculate the extension length */
    uint16_t exMsgHeaderLen = sizeof(uint16_t);
    uint16_t exMsgDataLen = sizeof(uint16_t) * (uint16_t)config->groupsSize;

    /* Pack the extension header */
    int32_t ret = PackExtensionHeader(HS_EX_TYPE_SUPPORTED_GROUPS, exMsgHeaderLen + exMsgDataLen, pkt);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    /* Pack the extended support group */
    (void)PackAppendUint16ToBuf(pkt, exMsgDataLen);

    for (uint32_t index = 0; index < config->groupsSize; index++) {
        (void)PackAppendUint16ToBuf(pkt, config->groups[index]);
    }

    return HITLS_SUCCESS;
}

#ifdef HITLS_TLS_FEATURE_QUIC_TLS
/* Pack the QUIC transport parameters extension in EncryptedExtensions. The
 * server must have set local transport parameters and selected an ALPN protocol. */
static int32_t PackEncryptedQuicTransportParams(const TLS_Ctx *ctx, PackPacket *pkt)
{
    const QUIC_TLS_Ctx *quicTlsCtx = ctx->quicTlsCtx;
    if (quicTlsCtx->localTransportParams == NULL || quicTlsCtx->localTransportParamsLen == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_CONFIG_INVALID_SET);
        return HITLS_CONFIG_INVALID_SET;
    }
    if (ctx->negotiatedInfo.alpnSelected == NULL || ctx->negotiatedInfo.alpnSelectedSize == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_CONFIG_INVALID_SET);
        return HITLS_CONFIG_INVALID_SET;
    }
    int32_t ret = PackExtensionHeader(HS_EX_TYPE_QUIC_TRANSPORT_PARAMETERS,
        (uint16_t)quicTlsCtx->localTransportParamsLen, pkt);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ret = PackAppendDataToBuf(pkt, quicTlsCtx->localTransportParams, quicTlsCtx->localTransportParamsLen);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ctx->hsCtx->extFlag.haveQuicTlsTransportParams = true;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_QUIC_TLS */

#ifdef HITLS_TLS_MTC
static int32_t PackServerTrustAnchors(const TLS_Ctx *ctx, PackPacket *pkt)
{
    if (ctx->negotiatedInfo.version != HITLS_VERSION_TLS13 ||
        ctx->hsCtx == NULL || ctx->hsCtx->mtcUsableSlotMask == 0 || ctx->negotiatedInfo.isResume) {
        return HITLS_SUCCESS;
    }
    CERT_MgrCtx *mgrCtx = ctx->config.tlsConfig.certMgrCtx;
    if (mgrCtx == NULL) {
        return HITLS_SUCCESS;
    }
    uint8_t derived[2u * (1u + TLS_MTC_TA_ID_MAX_LEN)];
    uint32_t derivedLen = (uint32_t)sizeof(derived);
    if (SAL_CERT_BuildMtcAnchorList(mgrCtx, ctx->hsCtx->mtcUsableSlotMask, derived, &derivedLen) != HITLS_SUCCESS ||
        derivedLen == 0 || derivedLen > TLS_MTC_TA_LIST_MAX_LEN) {
        return HITLS_SUCCESS; /* draft §4.1: omit extension when no usable anchor IDs exist */
    }
    uint16_t listLen = (uint16_t)derivedLen;
    uint16_t extLen = (uint16_t)(sizeof(uint16_t) + listLen);
    int32_t ret = PackReserveBytes(pkt, (uint32_t)HS_EX_HEADER_LEN + extLen, NULL);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ret = PackExtensionHeader(HS_EX_TYPE_TRUST_ANCHORS, extLen, pkt);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ret = PackAppendUint16ToBuf(pkt, listLen);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    return PackAppendDataToBuf(pkt, derived, listLen);
}
#endif

/**
 * @brief Pack the Encrypted_extensions extension.
 *
 * @param ctx [IN] TLS context
 * @param pkt [IN/OUT] Context for packing
 *
 * @retval HITLS_SUCCESS succeeded.
 * @retval For other error codes, see hitls_error.h.
 */
static int32_t PackEncryptedExs(const TLS_Ctx *ctx, PackPacket *pkt)
{
    int32_t ret = HITLS_SUCCESS;
    uint32_t listSize;

    const PackExtInfo extMsgList[] = {
        {.exMsgType = HS_EX_TYPE_SUPPORTED_GROUPS,
         .needPack = true,
         .packFunc = PackEncryptedSupportedGroups},
        {.exMsgType = HS_EX_TYPE_EARLY_DATA,    /* This field is available only in 0-rrt mode */
         .needPack = false,
         .packFunc = NULL},
#ifdef HITLS_TLS_FEATURE_SNI
        {.exMsgType = HS_EX_TYPE_SERVER_NAME,    /* During extension, only empty SNI extensions are encapsulated. */
         .needPack = ctx->negotiatedInfo.isSniStateOK,
         .packFunc = NULL},
#endif /* HITLS_TLS_FEATURE_SNI */
#ifdef HITLS_TLS_FEATURE_RECORD_SIZE_LIMIT
        {.exMsgType = HS_EX_TYPE_RECORD_SIZE_LIMIT,
         .needPack = (ctx->negotiatedInfo.recordSizeLimit != 0),
         .packFunc = PackRecordSizeLimit},
#endif /* HITLS_TLS_FEATURE_RECORD_SIZE_LIMIT */
#ifdef HITLS_TLS_FEATURE_ALPN
        {.exMsgType = HS_EX_TYPE_APP_LAYER_PROTOCOLS,
         .needPack = (ctx->negotiatedInfo.alpnSelected != NULL),
         .packFunc = PackServerSelectAlpnProto},
#endif /* HITLS_TLS_FEATURE_ALPN */
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
        {.exMsgType = HS_EX_TYPE_QUIC_TRANSPORT_PARAMETERS,
         .needPack = QUIC_TLS_IsMode(ctx),
         .packFunc = PackEncryptedQuicTransportParams},
#endif
#ifdef HITLS_TLS_MTC
        /* trust_anchors: advertise AvailableTrustAnchorList whenever peer sent trust_anchors (TLS 1.3 only) */
        {.exMsgType = HS_EX_TYPE_TRUST_ANCHORS,
         .needPack = (ctx->negotiatedInfo.version == HITLS_VERSION_TLS13 &&
                      ctx->config.tlsConfig.isMtcSupport && ctx->negotiatedInfo.peerTrustAnchors),
         .packFunc = PackServerTrustAnchors},
#endif /* HITLS_TLS_MTC */
    };
#ifdef HITLS_TLS_FEATURE_CUSTOM_EXTENSION
    if (IsPackNeedCustomExtensions(CUSTOM_EXT_FROM_CTX(ctx), HITLS_EX_TYPE_ENCRYPTED_EXTENSIONS)) {
        ret = PackCustomExtensions(ctx, pkt, HITLS_EX_TYPE_ENCRYPTED_EXTENSIONS, NULL, 0);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }
#endif /* HITLS_TLS_FEATURE_CUSTOM_EXTENSION */

    /* Calculate the number of extended types */
    listSize = sizeof(extMsgList) / sizeof(extMsgList[0]);

    /* Pack the Server Hello extension */
    for (uint32_t index = 0; index < listSize; index++) {
        if (extMsgList[index].needPack == false) {
            continue;
        }
        /* Empty extension */
        if (extMsgList[index].packFunc == NULL) {
            ret = PackEmptyExtension(extMsgList[index].exMsgType, extMsgList[index].needPack, pkt);
            if (ret != HITLS_SUCCESS) {
                return ret;
            }
        }
        /* Non-empty extension */
        if (extMsgList[index].packFunc != NULL) {
            ret = extMsgList[index].packFunc(ctx, pkt);
            if (ret != HITLS_SUCCESS) {
                return ret;
            }
        }
    }

    return HITLS_SUCCESS;
}

/**
* @brief Pack the Encrypted_extensions message.
*
* @param ctx [IN] TLS context
* @param pkt [IN/OUT] Context for packing
*
* @retval HITLS_SUCCESS succeeded.
* @retval HITLS_PACK_NOT_ENOUGH_BUF_LENGTH The message buffer length is insufficient.
 */
int32_t PackEncryptedExtensions(const TLS_Ctx *ctx, PackPacket *pkt)
{
    uint32_t extensionsLenPosition = 0u;

    /* Start packing extensions length field */
    int32_t ret = PackStartLengthField(pkt, sizeof(uint16_t), &extensionsLenPosition);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    /* Pack the encrypted_extensions extension */
    ret = PackEncryptedExs(ctx, pkt);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    /* Close extensions length field */
    if (*pkt->bufOffset > extensionsLenPosition + UINT16_MAX + sizeof(uint16_t)) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17418, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                              "PackEncryptedExtensions: extensions list length exceeds the uint16 length field.", 0, 0,
                              0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_INTERNAL_EXCEPTION);
        return HITLS_INTERNAL_EXCEPTION;
    }
    PackCloseUint16Field(pkt, extensionsLenPosition);

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_PROTO_TLS13_FAMILY && HITLS_TLS_HOST_SERVER */
