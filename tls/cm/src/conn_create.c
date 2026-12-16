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
#include <stdio.h>
#include <string.h>
#include "bsl_err_internal.h"
#include "tls_binlog_id.h"
#include "bsl_sal.h"
#include "bsl_errno.h"
#include "bsl_list.h"
#include "hitls_error.h"
#include "hitls_type.h"
#include "hitls_config.h"
#include "hitls_cert_type.h"
#include "hitls.h"
#include "tls.h"
#include "tls_config.h"
#include "cert.h"
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
#include "quic_tls_internal.h"
#endif
#ifdef HITLS_TLS_FEATURE_SESSION
#include "session.h"
#include "session_mgr.h"
#endif
#include "bsl_uio.h"
#include "config.h"
#include "config_check.h"
#include "config_type.h"
#include "conn_common.h"
#include "conn_init.h"
#include "crypt.h"
#include "cipher_suite.h"
#include "hs.h"
#include "hs_ctx.h"
#include "hs_dtls_timer.h"
#ifdef HITLS_TLS_FEATURE_DTLS_CID
#include "dtls_cid.h"
#endif

#ifdef HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES
static int32_t PeerInfoInit(HITLS_Ctx *ctx)
{
    ctx->peerInfo.caList = BSL_LIST_New(sizeof(HITLS_TrustedCANode *));
    if (ctx->peerInfo.caList == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16468, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "LIST_New fail", 0, 0, 0, 0);
        return HITLS_MEMALLOC_FAIL;
    }

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES */

/**
 * @ingroup    hitls
 * @brief      Create a TLS object and deep Copy the HITLS_Config to the HITLS_Ctx.
 * @attention  After the creation is successful, the HITLS_Config can be released.
 * @param      config [IN] config Context
 * @return     HITLS_Ctx Pointer. If the operation fails, null is returned.
 */
HITLS_Ctx *HITLS_New(HITLS_Config *config)
{
    if (config == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16469, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "config null", 0, 0, 0, 0);
        return NULL;
    }

    HITLS_Ctx *newCtx = (HITLS_Ctx *)BSL_SAL_Calloc(1u, sizeof(HITLS_Ctx));
    if (newCtx == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16470, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "Calloc fail", 0, 0, 0, 0);
        return NULL;
    }
    int32_t ret = HITLS_SUCCESS;
#ifdef HITLS_TLS_PROTO_DFX_CHECK
    ret = CheckConfig(config);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16471, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "CheckConfig fail, ret %d", ret, 0, 0, 0);
        BSL_SAL_FREE(newCtx);
        return NULL;
    }
#endif
    ret = DumpConfig(newCtx, config);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16472, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "DumpConfig fail, ret %d", ret, 0, 0, 0);
        BSL_SAL_FREE(newCtx);
        return NULL;
    }
    (void)HITLS_CFG_UpRef(config);
    newCtx->globalConfig = config;
#if defined(HITLS_TLS_PROTO_DATAGRAM)
    ret = HS_ReassQueueInit(newCtx);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17181, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "ReassNew fail", 0, 0, 0, 0);
        HITLS_Free(newCtx);
        return NULL;
    }
#endif
#ifdef HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES
    ret = PeerInfoInit(newCtx);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16473, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "PeerInfoInit fail, ret %d", ret, 0, 0, 0);
        HITLS_Free(newCtx);
        return NULL;
    }
#endif
    ChangeConnState(newCtx, CM_STATE_IDLE);
    return newCtx;
}

#ifdef HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES
static void CaListNodeDestroy(void *data)
{
    HITLS_TrustedCANode *tmpData = (HITLS_TrustedCANode *)data;
    BSL_SAL_FREE(tmpData->data);
    BSL_SAL_FREE(tmpData);
}
#endif /* HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES */

static void CleanPeerInfo(PeerInfo *peerInfo)
{
    BSL_SAL_FREE(peerInfo->groups);
    peerInfo->groupsSize = 0;
    BSL_SAL_FREE(peerInfo->cipherSuites);
    peerInfo->cipherSuitesSize = 0;
#ifdef HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES
    BSL_LIST_FREE(peerInfo->caList, (BSL_LIST_PFUNC_FREE)CaListNodeDestroy);
#endif /* HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES */
    BSL_SAL_FREE(peerInfo->signatureAlgorithms);
    peerInfo->signatureAlgorithmsSize = 0;
}

#if defined(HITLS_TLS_EXTENSION_COOKIE) || defined(HITLS_TLS_FEATURE_ALPN) || defined(HITLS_TLS_FEATURE_SNI) || \
    defined(HITLS_TLS_FEATURE_DTLS_CID) || \
    defined(HITLS_TLS_MTC)
static void CleanNegotiatedInfo(TLS_NegotiatedInfo *negotiatedInfo)
{
#ifdef HITLS_TLS_EXTENSION_COOKIE
    BSL_SAL_FREE(negotiatedInfo->cookie);
#endif
#ifdef HITLS_TLS_FEATURE_ALPN
    BSL_SAL_FREE(negotiatedInfo->alpnSelected);
#endif
#ifdef HITLS_TLS_FEATURE_SNI
    BSL_SAL_FREE(negotiatedInfo->serverName);
#endif
#ifdef HITLS_TLS_FEATURE_DTLS_CID
    BSL_SAL_FREE(negotiatedInfo->cidCtx);
#endif
#ifdef HITLS_TLS_MTC
    BSL_SAL_FREE(negotiatedInfo->peerTrustAnchorIds);
#endif
}
#endif

/**
 * @ingroup hitls
 * @brief   Release the TLS connection.
 * @param   ctx [IN] TLS connection handle.
 * @return  void
 */
void HITLS_Free(HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
#ifdef HITLS_TLS_CONFIG_STATE
    ctx->rwstate = HITLS_NOTHING;
#endif
    CONN_Deinit(ctx);
#if defined(HITLS_TLS_PROTO_DATAGRAM)
    HS_ReassQueueFree(ctx);
#endif
    BSL_UIO_FreeChain(ctx->uio);
#ifdef HITLS_TLS_FEATURE_FLIGHT
    BSL_UIO_FreeChain(ctx->rUio);
#endif
#ifdef HITLS_TLS_FEATURE_SESSION
    /* Release certificate resources before releasing the config file. Otherwise, memory leakage occurs */
    HITLS_SESS_Free(ctx->session);
#endif
    CFG_CleanConfig(&ctx->config.tlsConfig);
    HITLS_CFG_FreeConfig(ctx->globalConfig);
    CleanPeerInfo(&(ctx->peerInfo));
#if defined(HITLS_TLS_EXTENSION_COOKIE) || defined(HITLS_TLS_FEATURE_ALPN) || defined(HITLS_TLS_FEATURE_SNI) || \
    defined(HITLS_TLS_FEATURE_DTLS_CID) || \
    defined(HITLS_TLS_MTC)
    CleanNegotiatedInfo(&ctx->negotiatedInfo);
#endif
#ifdef HITLS_TLS_FEATURE_PHA
    SAL_CRYPT_DigestFree(ctx->phaHash);
    SAL_CRYPT_DigestFree(ctx->phaCurHash);
    BSL_SAL_FREE(ctx->certificateReqCtx);
#endif
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    QUIC_TLS_CtxFree(ctx->quicTlsCtx);
    ctx->quicTlsCtx = NULL;
#endif
#ifdef HITLS_TLS_FEATURE_MODE_ASYNC
    if (ctx->asyncTask != NULL) {
        /* Severe usage error: the precondition of HITLS_Free is no outstanding
         * task; the coroutine stack still references this connection. */
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17432, BSL_LOG_LEVEL_FATAL, BSL_LOG_BINLOG_TYPE_RUN,
                              "free with outstanding async task", 0, 0, 0, 0);
    }
    if (ctx->asyncNotifyCtx != NULL) {
        BSL_ASYNC_NotifyCtxFree(ctx->asyncNotifyCtx);
        ctx->asyncNotifyCtx = NULL;
    }
#endif
    ConnCleanSensitiveData(ctx);
    BSL_SAL_Free(ctx);
}

#ifdef HITLS_TLS_FEATURE_SESSION
static int32_t HITLS_ClearBadSession(HITLS_Ctx *ctx)
{
    if (ctx->session != NULL && (ctx->shutdownState & HITLS_SENT_SHUTDOWN) == 0 &&
        !(ctx->state == CM_STATE_HANDSHAKING || ctx->state == CM_STATE_IDLE)) {
        SESSMGR_RemoveSession(ctx->globalConfig, ctx->session);
        return HITLS_SESS_ERR_BAD_SESSION;
    }
    return HITLS_SUCCESS;
}
#endif
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
static void CleanSecret(HITLS_Ctx *ctx)
{
    BSL_SAL_CleanseData(ctx->clientAppTrafficSecret, MAX_DIGEST_SIZE);
    BSL_SAL_CleanseData(ctx->serverAppTrafficSecret, MAX_DIGEST_SIZE);
    BSL_SAL_CleanseData(ctx->resumptionMasterSecret, MAX_DIGEST_SIZE);
#ifdef HITLS_TLS_FEATURE_EXPORT_KEY_MATERIAL
    BSL_SAL_CleanseData(ctx->exporterMasterSecret, MAX_DIGEST_SIZE);
#endif
}
#endif
int32_t HITLS_Clear(HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }
#ifdef HITLS_TLS_FEATURE_MODE_ASYNC
    if (ctx->asyncTask != NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17431, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                              "clear rejected while async task outstanding", 0, 0, 0, 0);
        return HITLS_ASYNC_ERR_OPERATION_BUSY;
    }
#endif
    ctx->rwstate = HITLS_NOTHING;
    ctx->appWriteOffset = 0;
    ctx->appWriteData = NULL;
#ifdef HITLS_TLS_FEATURE_SESSION
    if (HITLS_ClearBadSession(ctx) != HITLS_SUCCESS) {
        HITLS_SESS_Free(ctx->session);
        ctx->session = NULL;
    }
#endif
    CONN_Deinit(ctx);
#if defined(HITLS_TLS_PROTO_DATAGRAM)
    HS_ReassQueueClear(ctx);
#endif
#if defined(HITLS_TLS_PROTO_DATAGRAM) && defined(HITLS_BSL_UIO_UDP)
    HS_StopTimer(ctx);
    HS_Stop2MslTimer(ctx);
    ctx->dtls2MslDeadline = (BSL_TIME){0};
#endif
    ctx->hsCtx = NULL;
    ctx->ccsCtx = NULL;
    ctx->alertCtx = NULL;
    ctx->recCtx = NULL;
    CleanPeerInfo(&(ctx->peerInfo));
#if defined(HITLS_TLS_EXTENSION_COOKIE) || defined(HITLS_TLS_FEATURE_ALPN) || defined(HITLS_TLS_FEATURE_SNI) || \
    defined(HITLS_TLS_FEATURE_DTLS_CID) || \
    defined(HITLS_TLS_MTC)
    CleanNegotiatedInfo(&ctx->negotiatedInfo);
#endif
    memset(&ctx->negotiatedInfo, 0, sizeof(TLS_NegotiatedInfo));
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
    CleanSecret(ctx);
#endif
    ctx->userShutDown = false;
    ctx->userRenego = false;
    ctx->preState = CM_STATE_IDLE;
    ctx->state = CM_STATE_IDLE;
    ctx->shutdownState = 0;
    ctx->haveClientPointFormats = false;
#ifdef HITLS_TLS_PROTO_DTLS13
    ctx->dtls13NextSendSeq = 0;
    ctx->dtls13ExpectRecvSeq = 0;
#endif
#ifdef HITLS_TLS_FEATURE_DTLS_CID
    ctx->newCidState = DTLS_CID_MSG_STATE_IDLE;
    ctx->reqCidState = DTLS_CID_MSG_STATE_IDLE;
    ctx->reqCidNum = 0;
#endif
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    QUIC_TLS_CtxReset(ctx->quicTlsCtx);
#endif
    return HITLS_SUCCESS;
}

#ifdef HITLS_TLS_FEATURE_FLIGHT
int32_t HITLS_SetReadUio(HITLS_Ctx *ctx, BSL_UIO *uio)
{
    if ((ctx == NULL) || (uio == NULL)) {
        return HITLS_NULL_INPUT;
    }

    int32_t ret = BSL_UIO_UpRef(uio);
    if (ret != BSL_SUCCESS) {
        return HITLS_UIO_FAIL;
    }

    if (ctx->rUio != NULL) {
        /* A message is displayed, warning the user that the UIO is set repeatedly */
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15662, BSL_LOG_LEVEL_WARN, BSL_LOG_BINLOG_TYPE_RUN,
            "Warning: Repeated uio setting.", 0, 0, 0, 0);
        /* Release the original UIO */
        BSL_UIO_FreeChain(ctx->rUio);
    }

    ctx->rUio = uio;

    return HITLS_SUCCESS;
}
#endif

static void ConfigPmtu(HITLS_Ctx *ctx, BSL_UIO *uio)
{
    (void)ctx;
    (void)uio;
#ifdef HITLS_TLS_PROTO_DATAGRAM
    /* The PMTU needs to be set for DTLS. If the PMTU is not set, use the default value */
    if ((ctx->config.pmtu == 0) && IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask)) {
        if (BSL_UIO_GetUioChainTransportType(uio, BSL_UIO_SCTP)) {
            ctx->config.pmtu = DTLS_SCTP_PMTU;
        } else {
            uint8_t overhead = 0;
            (void)BSL_UIO_Ctrl(ctx->uio, BSL_UIO_UDP_GET_MTU_OVERHEAD, sizeof(uint8_t), &overhead);
            ctx->config.pmtu = DTLS_DEFAULT_PMTU - (uint16_t)overhead;
        }
    }
#endif
}

/**
 * @ingroup hitls
 * @brief   Set the UIO for the HiTLS context.
 * @attention This function must be called before HITLS_Connect and HITLS_Accept and released after HITLS_Free. If this
 *          function has been called, you must call BSL_UIO_Free to release the UIO.
 * @param   ctx [OUT] TLS connection handle.
 * @param   uio [IN] UIO object
 * @return  HITLS_SUCCESS succeeded
 *          Other Error Codes, see hitls_error.h
 */
int32_t HITLS_SetUio(HITLS_Ctx *ctx, BSL_UIO *uio)
{
    if ((ctx == NULL) || (uio == NULL)) {
        return HITLS_NULL_INPUT;
    }

    /* The UIO count increases by 1, and the reference counting is performed for the write UIO */
    int32_t ret = BSL_UIO_UpRef(uio);
    if (ret != BSL_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16474, BSL_LOG_LEVEL_FATAL, BSL_LOG_BINLOG_TYPE_RUN,
            "UIO_UpRef fail, ret %d", ret, 0, 0, 0);
        return HITLS_UIO_FAIL;
    }
#ifdef HITLS_TLS_FEATURE_FLIGHT
    /* The UIO count increases by 1, and the reference counting is performed for reading the UIO */
    ret = BSL_UIO_UpRef(uio);
    if (ret != BSL_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16475, BSL_LOG_LEVEL_FATAL, BSL_LOG_BINLOG_TYPE_RUN,
            "UIO_UpRef fail, ret %d", ret, 0, 0, 0);
        BSL_UIO_Free(uio); // free Drop the one on the top.
        return HITLS_UIO_FAIL;
    }
#endif
    /* The original write uio is not empty */
    if (ctx->uio != NULL) {
        /* A message is displayed, warning the user that the UIO is set repeatedly. */
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15960, BSL_LOG_LEVEL_WARN, BSL_LOG_BINLOG_TYPE_RUN,
            "Warning: Repeated uio setting.", 0, 0, 0, 0);
        /* Release the original write UIO */
        if (ctx->bUio != NULL) {
            ctx->uio = BSL_UIO_PopCurrent(ctx->uio);
        }
        BSL_UIO_FreeChain(ctx->uio);
    }
    ctx->uio = uio;
#ifdef HITLS_TLS_FEATURE_FLIGHT
    if (ctx->bUio != NULL) {
        ret = BSL_UIO_Append(ctx->bUio, ctx->uio);
        if (ret != BSL_SUCCESS) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16476, BSL_LOG_LEVEL_FATAL, BSL_LOG_BINLOG_TYPE_RUN,
                "UIO_Append fail, ret %d", ret, 0, 0, 0);
            BSL_UIO_Free(uio); // free Drop the one on the top.
            return HITLS_UIO_FAIL;
        }
        ctx->uio = ctx->bUio;
    }
    /* The original read UIO is not empty */
    if (ctx->rUio != NULL) {
        /* A message is displayed, warning the user that the UIO is set repeatedly */
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15253, BSL_LOG_LEVEL_WARN, BSL_LOG_BINLOG_TYPE_RUN,
            "Warning: Repeated uio setting.", 0, 0, 0, 0);
        /* Release the original read UIO */
        BSL_UIO_FreeChain(ctx->rUio);
    }
    ctx->rUio = uio;
#endif
    ConfigPmtu(ctx, uio);
    return HITLS_SUCCESS;
}

BSL_UIO *HITLS_GetUio(const HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return NULL;
    }
#ifdef HITLS_TLS_FEATURE_FLIGHT
    /* If |bUio| is active, the true caller-configured uio is its |next_uio|. */
    if (ctx->config.tlsConfig.isFlightTransmitEnable == true && ctx->bUio != NULL) {
        return BSL_UIO_Next(ctx->bUio);
    }
#endif
    return ctx->uio;
}

BSL_UIO *HITLS_GetReadUio(const HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return NULL;
    }
    return ctx->rUio;
}

/**
 * @ingroup hitls
 * @brief   Obtain user data from the HiTLS context. Generally, this interface is invoked during the callback registered
 *          with the HiTLS.
 * @attention must be invoked before HITLS_Connect and HITLS_Accept. The life cycle of the user identifier must be
 *           longer than the life cycle of the TLS object.
 * @param  ctx [OUT] TLS connection handle.
 * @param  userData [IN] User identifier.
 * @retval HITLS_SUCCESS succeeded.
 * @retval HITLS_NULL_INPUT The input parameter TLS object is a null pointer.
 */
void *HITLS_GetUserData(const HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return NULL;
    }

    return ctx->config.userData;
}

/**
 * @ingroup hitls
 * @brief User data is stored in the HiTLS context and can be obtained from the callback registered with the HiTLS.
 * @attention must be invoked before HITLS_Connect and HITLS_Accept. The life cycle of the user identifier must be
 *            longer than the life cycle of the TLS object. If the user data needs to be cleared, the
 * HITLS_SetUserData(ctx, NULL) interface can be invoked directly. The Clean interface is not provided separately.
 * @param  ctx [OUT] TLS connection handle.
 * @param  userData [IN] User identifier.
 * @retval HITLS_SUCCESS succeeded.
 * @retval HITLS_NULL_INPUT The input parameter TLS object is a null pointer.
 */
int32_t HITLS_SetUserData(HITLS_Ctx *ctx, void *userData)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    ctx->config.userData = userData;
    return HITLS_SUCCESS;
}

int32_t HITLS_SetErrorCode(HITLS_Ctx *ctx, int32_t errorCode)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    ctx->errorCode = errorCode;
    return HITLS_SUCCESS;
}

int32_t HITLS_GetErrorCode(const HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return ctx->errorCode;
}

#ifdef HITLS_TLS_FEATURE_ALPN
int32_t HITLS_GetSelectedAlpnProto(HITLS_Ctx *ctx, uint8_t **proto, uint32_t *protoLen)
{
    if (ctx == NULL || proto == NULL || protoLen == NULL) {
        return HITLS_NULL_INPUT;
    }

    *proto = ctx->negotiatedInfo.alpnSelected;
    *protoLen = ctx->negotiatedInfo.alpnSelectedSize;

    return HITLS_SUCCESS;
}
#endif

int32_t HITLS_IsServer(const HITLS_Ctx *ctx, bool *isServer)
{
    if (ctx == NULL || isServer == NULL) {
        return HITLS_NULL_INPUT;
    }

    *isServer = !ctx->isClient;

    return HITLS_SUCCESS;
}

#ifdef HITLS_TLS_FEATURE_SESSION
/* Configure the handle for the session information about the HITLS link */
int32_t HITLS_SetSession(HITLS_Ctx *ctx, HITLS_Session *session)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }
    HITLS_ClearBadSession(ctx);
    /* The client and server are specified only in hitls connect/accept. Therefore, the client cannot be specified here
     */
    HITLS_SESS_Free(ctx->session);

    /* Ignore whether the HITLS_SESS_Dup return is NULL or non-NULL */
    ctx->session = HITLS_SESS_Dup(session);
    if (ctx->session != NULL) {
        ctx->peerInfo.verifyResult = SESS_GetVerifyResult(ctx->session);
    }
    return HITLS_SUCCESS;
}

/* Obtain the session information handle and directly obtain the pointer */
HITLS_Session *HITLS_GetSession(const HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return NULL;
    }
    return ctx->session;
}

/* Obtain the handle of the copied session information */
HITLS_Session *HITLS_GetDupSession(HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return NULL;
    }
    return HITLS_SESS_Dup(ctx->session);
}
#endif

#ifdef HITLS_TLS_CONNECTION_INFO_NEGOTIATION
int32_t HITLS_GetLocalSignScheme(const HITLS_Ctx *ctx, HITLS_SignHashAlgo *localSignScheme)
{
    if (ctx == NULL || localSignScheme == NULL) {
        return HITLS_NULL_INPUT;
    }

    *localSignScheme = ctx->negotiatedInfo.signScheme;
    return HITLS_SUCCESS;
}
#endif

#ifdef HITLS_TLS_CONNECTION_INFO_NEGOTIATION
int32_t HITLS_GetPeerSignScheme(const HITLS_Ctx *ctx, HITLS_SignHashAlgo *peerSignScheme)
{
    if (ctx == NULL || peerSignScheme == NULL) {
        return HITLS_NULL_INPUT;
    }

    *peerSignScheme = ctx->peerInfo.peerSignHashAlg;
    return HITLS_SUCCESS;
}

static int32_t CalculateSharedSigAlgs(const HITLS_Ctx *ctx, uint16_t *sharedAlgs, int32_t maxCount)
{
    // Check if peer's algorithms have been received
    if (ctx->peerInfo.signatureAlgorithms == NULL || ctx->peerInfo.signatureAlgorithmsSize == 0) {
        return 0;
    }

    // Get local configured algorithms
    const uint16_t *localAlgs = ctx->config.tlsConfig.signAlgorithms;
    uint16_t localAlgsSize = ctx->config.tlsConfig.signAlgorithmsSize;

    if (localAlgs == NULL || localAlgsSize == 0) {
        return 0;
    }
    bool serverPreference = ctx->config.tlsConfig.isSupportServerPreference;

    const uint16_t *pref = serverPreference ? localAlgs : ctx->peerInfo.signatureAlgorithms;
    uint16_t prefSize = serverPreference ? localAlgsSize : ctx->peerInfo.signatureAlgorithmsSize;
    const uint16_t *allow = serverPreference ? ctx->peerInfo.signatureAlgorithms : localAlgs;
    uint16_t allowSize = serverPreference ? ctx->peerInfo.signatureAlgorithmsSize : localAlgsSize;

    int32_t sharedCount = 0;

    for (uint16_t i = 0; i < prefSize && sharedCount < maxCount; i++) {
        uint16_t sig = pref[i];
        const TLS_SigSchemeInfo *info = ConfigGetSignatureSchemeInfo(&ctx->config.tlsConfig, sig);
        if (info == NULL) {
            continue;
        }

        if (!SAL_CERT_IsSignAlgorithmAllowed(ctx, sig, allow, allowSize, false)) {
            continue;
        }
        sharedAlgs[sharedCount++] = sig;
    }

    return sharedCount;
}

int32_t HITLS_GetSharedSigAlgs(const HITLS_Ctx *ctx, int32_t idx, uint16_t *signatureScheme, int32_t *keyType,
    int32_t *paraId)
{
    if (ctx == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17001, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "HITLS_GetSharedSigAlgs: ctx is NULL", 0, 0, 0, 0);
        return 0;
    }
    uint16_t version = ctx->negotiatedInfo.version;
    if (version < HITLS_VERSION_TLS12 && version != HITLS_VERSION_DTLS12) {
        return 0;
    }

    uint16_t sharedAlgs[MAX_SIGNATURE_ALGORITHMS_COUNT];
    int32_t sharedCount = CalculateSharedSigAlgs(ctx, sharedAlgs, MAX_SIGNATURE_ALGORITHMS_COUNT);
    if (sharedCount == 0) {
        return 0;
    }

    if (idx < 0) {
        return sharedCount;
    }

    if (idx >= sharedCount) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17002, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "HITLS_GetSharedSigAlgs: idx %d out of range (max: %d)", idx, sharedCount, 0, 0);
        return 0;
    }

    // Extract algorithm information for the specified index
    uint16_t targetScheme = sharedAlgs[idx];

    // Return signatureScheme
    if (signatureScheme != NULL) {
        *signatureScheme = targetScheme;
    }

    // Get keyType and paraId from TLS_SigSchemeInfo
    if (keyType != NULL || paraId != NULL) {
        const TLS_SigSchemeInfo *info = ConfigGetSignatureSchemeInfo(&ctx->config.tlsConfig, targetScheme);

        // Use ternary operator to simplify assignment: return info value if available, otherwise 0
        if (keyType != NULL) {
            *keyType = (info != NULL) ? info->keyType : 0;
        }
        if (paraId != NULL) {
            *paraId = (info != NULL) ? info->paraId : 0;
        }
    }

    return sharedCount;
}
#endif

int32_t HITLS_SetEcGroups(HITLS_Ctx *ctx, uint16_t *lst, uint32_t groupSize)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_SetGroups(&(ctx->config.tlsConfig), lst, groupSize);
}

#ifdef HITLS_TLS_CONFIG_CIPHER_SUITE
int32_t HITLS_SetGroupList(HITLS_Ctx *ctx, const char *groups, uint32_t groupNamesLen)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_SetGroupList(&(ctx->config.tlsConfig), groups, groupNamesLen);
}
#endif /* HITLS_TLS_CONFIG_CIPHER_SUITE */

int32_t HITLS_SetSigalgsList(HITLS_Ctx *ctx, const uint16_t *signAlgs, uint16_t signAlgsSize)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_SetSignature(&(ctx->config.tlsConfig), signAlgs, signAlgsSize);
}

#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
int32_t HITLS_GetRenegotiationSupport(const HITLS_Ctx *ctx, bool *isSupportRenegotiation)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_GetRenegotiationSupport(&(ctx->config.tlsConfig), isSupportRenegotiation);
}
#endif

int32_t HITLS_SetEcPointFormats(HITLS_Ctx *ctx, const uint8_t *pointFormats, uint32_t pointFormatsSize)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }
    return HITLS_CFG_SetEcPointFormats(&(ctx->config.tlsConfig), pointFormats, pointFormatsSize);
}

int32_t HITLS_ClearChainCerts(HITLS_Ctx *ctx)
{
    if (ctx == NULL || ctx->config.tlsConfig.certMgrCtx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_ClearChainCerts(&(ctx->config.tlsConfig));
}

#ifdef HITLS_TLS_FEATURE_CERT_MODE_CLIENT_VERIFY
int32_t HITLS_SetClientVerifySupport(HITLS_Ctx *ctx, bool support)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }
    return HITLS_CFG_SetClientVerifySupport(&(ctx->config.tlsConfig), support);
}

int32_t HITLS_SetNoClientCertSupport(HITLS_Ctx *ctx, bool support)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_SetNoClientCertSupport(&(ctx->config.tlsConfig), support);
}
#endif /* HITLS_TLS_FEATURE_CERT_MODE_CLIENT_VERIFY */
#ifdef HITLS_TLS_FEATURE_PHA
int32_t HITLS_SetPostHandshakeAuthSupport(HITLS_Ctx *ctx, bool support)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    if (support && QUIC_TLS_IsMode(ctx)) {
        return HITLS_CONFIG_UNSUPPORT;
    }
#endif

    return HITLS_CFG_SetPostHandshakeAuthSupport(&(ctx->config.tlsConfig), support);
}
#endif
#ifdef HITLS_TLS_FEATURE_CERT_MODE_VERIFY_PEER
int32_t HITLS_SetVerifyNoneSupport(HITLS_Ctx *ctx, bool support)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_SetVerifyNoneSupport(&(ctx->config.tlsConfig), support);
}
#endif /* HITLS_TLS_FEATURE_CERT_MODE_VERIFY_PEER */
#ifdef HITLS_TLS_FEATURE_CERT_MODE_CLIENT_VERIFY
int32_t HITLS_SetClientOnceVerifySupport(HITLS_Ctx *ctx, bool support)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_SetClientOnceVerifySupport(&(ctx->config.tlsConfig), support);
}
#endif
#ifdef HITLS_TLS_CONFIG_MANUAL_DH
int32_t HITLS_SetDhAutoSupport(HITLS_Ctx *ctx, bool support)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_SetDhAutoSupport(&(ctx->config.tlsConfig), support);
}

int32_t HITLS_SetTmpDh(HITLS_Ctx *ctx, HITLS_CRYPT_Key *dhPkey)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_SetTmpDh(&(ctx->config.tlsConfig), dhPkey);
}
#endif
#if defined(HITLS_TLS_CONNECTION_INFO_NEGOTIATION) && defined(HITLS_TLS_FEATURE_SESSION)
HITLS_CERT_Chain *HITLS_GetPeerCertChain(const HITLS_Ctx *ctx)
{
    CERT_Pair *certPair = NULL;
    if (ctx == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16477, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "ctx null", 0, 0, 0, 0);
        return NULL;
    }

    if (ctx->hsCtx != NULL && ctx->hsCtx->peerCert != NULL) {
        return SAL_CERT_PAIR_GET_CHAIN(ctx->hsCtx->peerCert);
    }

    int32_t ret = SESS_GetPeerCert(ctx->session, &certPair);
    if (ret != HITLS_SUCCESS || certPair == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16478, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "ret %d, GetPeerCert fail", ret, 0, 0, 0);
        return NULL;
    }

    HITLS_CERT_Chain *certChain = SAL_CERT_PAIR_GET_CHAIN(certPair);
    return certChain;
}
#endif
#ifdef HITLS_TLS_CONNECTION_INFO_NEGOTIATION
HITLS_TrustedCAList *HITLS_GetPeerCAList(const HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return NULL;
    }

    return ctx->peerInfo.caList;
}
#endif

#ifdef HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES
HITLS_TrustedCAList *HITLS_GetCAList(const HITLS_Ctx *ctx)
{
    if (ctx == NULL) {
        return NULL;
    }

    return HITLS_CFG_GetCAList(&(ctx->config.tlsConfig));
}

int32_t HITLS_SetCAList(HITLS_Ctx *ctx, HITLS_TrustedCAList *list)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_SetCAList(&(ctx->config.tlsConfig), list);
}
#endif /* HITLS_TLS_FEATURE_CERTIFICATE_AUTHORITIES */

#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
int32_t HITLS_GetSecureRenegotiationSupport(const HITLS_Ctx *ctx, bool *isSecureRenegotiation)
{
    if (ctx == NULL || isSecureRenegotiation == NULL) {
        return HITLS_NULL_INPUT;
    }

    *isSecureRenegotiation = ctx->negotiatedInfo.isSecureRenegotiation;
    return HITLS_SUCCESS;
}
#endif

int32_t HITLS_SetCurrentCert(HITLS_Ctx *ctx, long option)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_SetCurrentCert(&(ctx->config.tlsConfig), option);
}

#ifdef HITLS_TLS_FEATURE_CERT_CB
int32_t HITLS_SetCertCb(HITLS_Ctx *ctx, HITLS_CertCb certCb, void *arg)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_SetCertCb(&(ctx->config.tlsConfig), certCb, arg);
}
#endif /* HITLS_TLS_FEATURE_CERT_CB */
#ifdef HITLS_TLS_MAINTAIN_KEYLOG
static int32_t Uint8ToHex(const uint8_t *srcBuf, size_t srcLen, size_t *offset,
    size_t destMaxSize, uint8_t *destBuf)
{
    if (destMaxSize < 1) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16479, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "destMaxSize err", 0, 0, 0, 0);
        return HITLS_NULL_INPUT;
    }
    size_t length = (destMaxSize - 1) / 2;
    if (destBuf == NULL || offset == NULL || srcLen == 0 || srcBuf == NULL || length < srcLen) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16480, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "input null", 0, 0, 0, 0);
        return HITLS_NULL_INPUT;
    }
    /** Initialization Offset */
    size_t offsetTemp = 0u;
    /* Converting an Array to a Hexadecimal Character String */
    for (size_t i = 0u; i < srcLen; i++) {
        int n = snprintf((char *)&destBuf[offsetTemp], (destMaxSize - offsetTemp), "%02x", srcBuf[i]);
        if (n < 0 || (size_t)n >= (destMaxSize - offsetTemp)) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16481, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "snprintf fail", 0, 0, 0, 0);
            return HITLS_INVALID_INPUT;
        }
        offsetTemp += (size_t)n;
        if (offsetTemp >= destMaxSize) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16482, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "There's not enough memory", 0, 0, 0, 0);
            return HITLS_INVALID_INPUT;
        }
    }
    /* Update Offset */
    *offset = offsetTemp;

    return HITLS_SUCCESS;
}

int32_t HITLS_LogSecret(HITLS_Ctx *ctx, const char *label, const uint8_t *secret, size_t secretLen)
{
    if (ctx == NULL || label == NULL || secret == NULL || secretLen == 0) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16483, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "input null", 0, 0, 0, 0);
        return HITLS_NULL_INPUT;
    }
    if (ctx->globalConfig->keyLogCb == NULL) {
        return HITLS_SUCCESS;
    }
    size_t offset = 0;
    uint8_t *random = ctx->negotiatedInfo.clientRandom;
    uint32_t randomLen = RANDOM_SIZE;
    size_t labelLen = strlen(label);
    const uint8_t blankSpace = 0x20; // ASCII code space
    // The length of random and secret needs to be converted into hexadecimal. Therefore, the length of random and
    // secret needs to be twice.
    size_t outLen = labelLen + randomLen + randomLen + secretLen + secretLen + 3;
    uint8_t *outBuffer = (uint8_t *)BSL_SAL_Calloc((uint32_t)outLen, sizeof(uint8_t));
    if (outBuffer == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16484, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "Calloc fail", 0, 0, 0, 0);
        return HITLS_MEMALLOC_FAIL;
    }

    // Combine label, random, and secret into a character string separated by spaces and end with '\0'.
    memcpy(outBuffer, label, labelLen);
    offset += labelLen;
    outBuffer[offset++] = blankSpace;
    size_t index = 0;

    // Convert random to a hexadecimal character string.
    int32_t ret = Uint8ToHex(random, randomLen, &index, outLen - offset, &outBuffer[offset]);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16485, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "random Uint8ToHex fail", 0, 0, 0, 0);
        BSL_SAL_FREE(outBuffer);
        return ret;
    }
    offset += index;
    outBuffer[offset++] = blankSpace;

    // Convert the master key buffer to a hexadecimal character string.
    ret = Uint8ToHex(secret, secretLen, &index, outLen - offset, &outBuffer[offset]);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16486, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "secret Uint8ToHex fail", 0, 0, 0, 0);
        BSL_SAL_FREE(outBuffer);
        return ret;
    }

    ctx->globalConfig->keyLogCb(ctx, (const char *)outBuffer);

    BSL_SAL_ClearFree(outBuffer, (uint32_t)outLen);
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_MAINTAIN_KEYLOG */

#ifdef HITLS_TLS_CONFIG_CERT_BUILD_CHAIN
int32_t HITLS_BuildCertChain(HITLS_Ctx *ctx, HITLS_BUILD_CHAIN_FLAG flag)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_BuildCertChain(&(ctx->config.tlsConfig), flag);
}
#endif

int32_t HITLS_CtrlSetVerifyParams(HITLS_Ctx *ctx, HITLS_CERT_Store *store, uint32_t cmd, int64_t in, void *inArg)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_CtrlSetVerifyParams(&(ctx->config.tlsConfig), store, cmd, in, inArg);
}

int32_t HITLS_CtrlGetVerifyParams(HITLS_Ctx *ctx, HITLS_CERT_Store *store, uint32_t cmd, void *out)
{
    if (ctx == NULL) {
        return HITLS_NULL_INPUT;
    }

    return HITLS_CFG_CtrlGetVerifyParams(&(ctx->config.tlsConfig), store, cmd, out);
}
