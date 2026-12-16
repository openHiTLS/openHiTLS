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

#include <stdint.h>
#include <stdbool.h>
#include "hitls_build.h"
#include <string.h>
#include "bsl_err_internal.h"
#include "bsl_log.h"
#include "tls_binlog_id.h"
#include "hitls_error.h"
#ifdef HITLS_TLS_MTC
#include "cert_mtc_props.h"
#endif
#include "rec.h"
#ifdef HITLS_TLS_FEATURE_PSK
#include "hitls_psk.h"
#endif
#ifdef HITLS_TLS_FEATURE_ALPN
#include "hitls_alpn.h"
#endif
#ifdef HITLS_TLS_FEATURE_SNI
#include "hitls_sni.h"
#endif
#ifdef HITLS_TLS_FEATURE_STATUS_REQUEST
#include "hitls_status_request.h"
#endif
#ifdef HITLS_TLS_FEATURE_SESSION
#include "session_mgr.h"
#endif

#ifdef HITLS_TLS_FEATURE_MAX_SEND_FRAGMENT
#define MAX_PLAINTEXT_LEN 16384u
#define MIN_MAX_SEND_FRAGMENT 512u
#endif
#ifdef HITLS_TLS_FEATURE_REC_INBUFFER_SIZE
#define MAX_INBUFFER_SIZE 18432u
#define MIN_INBUFFER_SIZE 512u
#endif
#ifdef HITLS_TLS_FEATURE_ALPN
#define MAX_ALPN_LIST_LEN 65535  /* Maximum length of the ALPN list in bytes. */
#endif

#ifdef HITLS_TLS_FEATURE_SNI
int32_t HITLS_CFG_SetServerName(HITLS_Config *config, uint8_t *serverName, uint32_t serverNameStrlen)
{
    if ((config == NULL) || (serverName == NULL) || (serverNameStrlen == 0)) {
        return HITLS_NULL_INPUT;
    }

    if (serverNameStrlen > HITLS_CFG_MAX_SIZE) {
        return HITLS_CONFIG_INVALID_LENGTH;
    }
    uint32_t serverNameSize = serverNameStrlen;
    if (serverName[serverNameStrlen - 1] != '\0') {
        serverNameSize += 1;
    }
    uint8_t *newData = (uint8_t *) BSL_SAL_Malloc(serverNameSize * sizeof(uint8_t));
    if (newData == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16606, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "Calloc fail", 0, 0, 0, 0);
        return HITLS_MEMALLOC_FAIL;
    }
    memcpy(newData, serverName, serverNameStrlen);
    newData[serverNameSize - 1] = '\0';

    BSL_SAL_FREE(config->serverName);
    config->serverName = newData;
    config->serverNameSize = serverNameSize;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetServerName(HITLS_Config *config, uint8_t **serverName, uint32_t *serverNameStrlen)
{
    if (config == NULL || serverName == NULL || serverNameStrlen == NULL) {
        return HITLS_NULL_INPUT;
    }

    *serverName = config->serverName;
    *serverNameStrlen =  config->serverNameSize;

    return HITLS_SUCCESS;
}
int32_t HITLS_CFG_SetServerNameCb(HITLS_Config *config, HITLS_SniDealCb callback)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->sniDealCb = callback;

    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_SetServerNameArg(HITLS_Config *config, void *arg)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->sniArg = arg;

    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetServerNameCb(HITLS_Config *config, HITLS_SniDealCb *callback)
{
    if (config == NULL || callback == NULL) {
        return HITLS_NULL_INPUT;
    }

    *callback = config->sniDealCb;

    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetServerNameArg(HITLS_Config *config, void **arg)
{
    if (config == NULL || arg == NULL) {
        return HITLS_NULL_INPUT;
    }

    *arg = config->sniArg;

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_SNI */

#ifdef HITLS_TLS_FEATURE_STATUS_REQUEST
int32_t HITLS_CFG_SetStatusRequestType(HITLS_Config *config, int32_t type)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    /* Only the defined status types and the disable sentinel are accepted. */
    if (type != HITLS_STATUS_REQUEST_TYPE_DISABLE && type != HITLS_STATUS_REQUEST_TYPE_OCSP) {
        return HITLS_INVALID_INPUT;
    }

    config->statusRequestType = type;

    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_SetStatusCb(HITLS_Config *config, HITLS_StatusCb cb, void *arg)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->statusCb = cb;
    config->statusCbArg = arg;

    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_SetStaplingOneCertCb(HITLS_Config *config, HITLS_StaplingOneCertCb cb, void *arg)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->staplingCb = cb;
    config->staplingCbArg = arg;

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_STATUS_REQUEST */

#ifdef HITLS_TLS_FEATURE_ALPN
static int32_t AlpnListValidationCheck(const uint8_t *alpnList, uint32_t alpnProtosLen)
{
    if (alpnProtosLen > MAX_ALPN_LIST_LEN) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16611, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "alpnProtosLen too long", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_CONFIG_INVALID_LENGTH);
        return HITLS_CONFIG_INVALID_LENGTH;
    }

    uint32_t index = 0u;

    while (index < alpnProtosLen) {
        if (alpnList[index] == 0) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16608, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "alpnList null", 0, 0, 0, 0);
            BSL_ERR_PUSH_ERROR(HITLS_CONFIG_INVALID_LENGTH);
            return HITLS_CONFIG_INVALID_LENGTH;
        }
        index += (alpnList[index] + 1);
    }

    if (index != alpnProtosLen) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16609, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "alpnProtosLen err", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_CONFIG_INVALID_LENGTH);
        return HITLS_CONFIG_INVALID_LENGTH;
    }

    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_SetAlpnProtos(HITLS_Config *config, const uint8_t *alpnProtos, uint32_t alpnProtosLen)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    /* If the input parameter is empty or the length is 0, clear the original alpn list */
    if (alpnProtosLen == 0 || alpnProtos == NULL) {
        BSL_SAL_FREE(config->alpnList);
        config->alpnListSize = 0;
        return HITLS_SUCCESS;
    }

    /* Add the check on alpnList. The expected format is |protoLen1|proto1|protoLen2|proto2|...| */
    if (AlpnListValidationCheck(alpnProtos, alpnProtosLen) != HITLS_SUCCESS) {
        return HITLS_CONFIG_INVALID_LENGTH;
    }

    uint8_t *alpnListTmp = (uint8_t *)BSL_SAL_Calloc(alpnProtosLen + 1, sizeof(uint8_t));
    if (alpnListTmp == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16610, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "Calloc fail", 0, 0, 0, 0);
        return HITLS_MEMALLOC_FAIL;
    }

    memcpy(alpnListTmp, alpnProtos, alpnProtosLen);

    BSL_SAL_FREE(config->alpnList);
    config->alpnList = alpnListTmp;
    /* Ignore ending 0s */
    config->alpnListSize = alpnProtosLen;

    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_SetAlpnProtosSelectCb(HITLS_Config *config, HITLS_AlpnSelectCb callback, void *userData)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->alpnSelectCb = callback;
    config->alpnUserData = userData;

    return HITLS_SUCCESS;
}

int32_t HITLS_SelectAlpnProtocol(uint8_t **out, uint8_t *outLen, const uint8_t *servAlpnList, uint32_t servAlpnListLen,
    const uint8_t *clientAlpnList, uint32_t clientAlpnListLen)
{
    bool nullInput = out == NULL || outLen == NULL || clientAlpnList == NULL || servAlpnList == NULL ||
        servAlpnListLen == 0 || clientAlpnListLen == 0;
    if (nullInput == true) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16690, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "intput null", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }

    /* Add the check on alpnList. The expected format is |protoLen1|proto1|protoLen2|proto2|...| */
    if (AlpnListValidationCheck(servAlpnList, servAlpnListLen) != HITLS_SUCCESS ||
        AlpnListValidationCheck(clientAlpnList, clientAlpnListLen) != HITLS_SUCCESS) {
        return HITLS_CONFIG_INVALID_LENGTH;
    }

    for (uint32_t i = 0; i < servAlpnListLen;) {
        for (uint32_t j = 0; j < clientAlpnListLen;) {
            if (servAlpnList[i] == clientAlpnList[j] &&
                (memcmp(&servAlpnList[i + 1], &clientAlpnList[j + 1], servAlpnList[i]) == 0)) {
                *out = (uint8_t *)(uintptr_t)&servAlpnList[i + 1];
                *outLen = servAlpnList[i];
                return HITLS_SUCCESS;
            }
            j = j + clientAlpnList[j];
            ++j;
        }
        i = i + servAlpnList[i];
        ++i;
    }

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_ALPN */

#ifdef HITLS_TLS_FEATURE_PSK
// Configure clientCb, which is used to obtain the PSK through identity hints
int32_t HITLS_CFG_SetPskClientCallback(HITLS_Config *config, HITLS_PskClientCb callback)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->pskClientCb = callback;
    return HITLS_SUCCESS;
}

// Set serverCb to obtain the PSK through identity.
int32_t HITLS_CFG_SetPskServerCallback(HITLS_Config *config, HITLS_PskServerCb callback)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->pskServerCb = callback;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_PSK */

#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
int32_t HITLS_CFG_SetClientRenegotiateSupport(HITLS_Config *config, bool support)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    config->allowClientRenegotiate = support;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetClientRenegotiateSupport(HITLS_Config *config, bool *isSupport)
{
    if (config == NULL || isSupport == NULL) {
        return HITLS_NULL_INPUT;
    }
    *isSupport = config->allowClientRenegotiate;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetRenegotiationSupport(const HITLS_Config *config, bool *isSupport)
{
    if (config == NULL || isSupport == NULL) {
        return HITLS_NULL_INPUT;
    }

    *isSupport = config->isSupportRenegotiation;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_RENEGOTIATION */

#if defined(HITLS_TLS_FEATURE_RENEGOTIATION) && defined(HITLS_TLS_FEATURE_SESSION)
int32_t HITLS_CFG_SetResumptionOnRenegoSupport(HITLS_Config *config, bool support)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    config->isResumptionOnRenego = support;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetResumptionOnRenegoSupport(HITLS_Config *config, bool *isSupport)
{
    if (config == NULL || isSupport == NULL) {
        return HITLS_NULL_INPUT;
    }
    *isSupport = config->isResumptionOnRenego;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_RENEGOTIATION && HITLS_TLS_FEATURE_SESSION */

#ifdef HITLS_TLS_FEATURE_SESSION
int32_t HITLS_CFG_SetSessionCacheMode(HITLS_Config *config, uint32_t mode)
{
    if (config == NULL || config->sessMgr == NULL) {
        return HITLS_NULL_INPUT;
    }

    SESSMGR_SetCacheMode(config->sessMgr, mode);
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetSessionCacheMode(HITLS_Config *config, uint32_t *mode)
{
    if (config == NULL || config->sessMgr == NULL || mode == NULL) {
        return HITLS_NULL_INPUT;
    }

    *mode = SESSMGR_GetCacheMode(config->sessMgr);
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_SetSessionCacheSize(HITLS_Config *config, uint32_t size)
{
    if (config == NULL || config->sessMgr == NULL) {
        return HITLS_NULL_INPUT;
    }

    SESSMGR_SetCacheSize(config->sessMgr, size);
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetSessionCacheSize(HITLS_Config *config, uint32_t *size)
{
    if (config == NULL || config->sessMgr == NULL || size == NULL) {
        return HITLS_NULL_INPUT;
    }

    *size = SESSMGR_GetCacheSize(config->sessMgr);
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_ClearTimeoutSession(HITLS_Config *config, uint64_t nowTime)
{
    if (config == NULL || config->sessMgr == NULL) {
        return HITLS_NULL_INPUT;
    }
    return SESSMGR_ClearTimeout(config, nowTime);
}

int32_t HITLS_CFG_RemoveSession(HITLS_Config *config, HITLS_Session *sess)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    return SESSMGR_RemoveSession(config, sess);
}

int32_t HITLS_CFG_SetSessionTimeout(HITLS_Config *config, uint64_t timeout)
{
    if (config == NULL || config->sessMgr == NULL) {
        return HITLS_NULL_INPUT;
    }

    SESSMGR_SetTimeout(config->sessMgr, timeout);
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetSessionTimeout(const HITLS_Config *config, uint64_t *timeout)
{
    if (config == NULL || config->sessMgr == NULL || timeout == NULL) {
        return HITLS_NULL_INPUT;
    }

    *timeout = SESSMGR_GetTimeout(config->sessMgr);
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_SetNewSessionCb(HITLS_Config *config, const HITLS_NewSessionCb newSessionCb)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->newSessionCb = newSessionCb;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_SESSION */

#ifdef HITLS_TLS_FEATURE_SESSION_TICKET
int32_t HITLS_CFG_SetTicketNums(HITLS_Config *config, uint32_t ticketNums)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->ticketNums = ticketNums;
    return HITLS_SUCCESS;
}

uint32_t HITLS_CFG_GetTicketNums(HITLS_Config *config)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    return config->ticketNums;
}

int32_t HITLS_CFG_SetSessionTicketSupport(HITLS_Config *config, bool support)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->isSupportSessionTicket = support;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetSessionTicketSupport(const HITLS_Config *config, bool *isSupport)
{
    if (config == NULL || isSupport == NULL) {
        return HITLS_NULL_INPUT;
    }

    *isSupport = config->isSupportSessionTicket;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_SetTicketKeyCallback(HITLS_Config *config, HITLS_TicketKeyCb callback)
{
    if (config == NULL || config->sessMgr == NULL) {
        return HITLS_NULL_INPUT;
    }

    SESSMGR_SetTicketKeyCb(config->sessMgr, callback);
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetSessionTicketKey(const HITLS_Config *config, uint8_t *key, uint32_t keySize, uint32_t *outSize)
{
    if (config == NULL || config->sessMgr == NULL || key == NULL || outSize == NULL) {
        return HITLS_NULL_INPUT;
    }

    return SESSMGR_GetTicketKey(config->sessMgr, key, keySize, outSize);
}

int32_t HITLS_CFG_SetSessionTicketKey(HITLS_Config *config, const uint8_t *key, uint32_t keySize)
{
    if (config == NULL || config->sessMgr == NULL || key == NULL ||
        (keySize != HITLS_TICKET_KEY_NAME_SIZE + HITLS_TICKET_KEY_SIZE + HITLS_TICKET_KEY_SIZE)) {
        return HITLS_NULL_INPUT;
    }

    return SESSMGR_SetTicketKey(config->sessMgr, key, keySize);
}
#endif /* HITLS_TLS_FEATURE_SESSION_TICKET */

#ifdef HITLS_TLS_FEATURE_SESSION_ID
int32_t HITLS_CFG_SetSessionIdCtx(HITLS_Config *config, const uint8_t *sessionIdCtx, uint32_t len)
{
    if (config == NULL || (sessionIdCtx == NULL && len != 0)) {
        return HITLS_NULL_INPUT;
    }

    if (len > sizeof(config->sessionIdCtx)) {
        return HITLS_MEMCPY_FAIL;
    }
    memcpy(config->sessionIdCtx, sessionIdCtx, len);
    /* The allowed value is 0 */
    config->sessionIdCtxSize = len;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_SESSION_ID */

#ifdef HITLS_TLS_FEATURE_SESSION_CACHE_CB
int32_t HITLS_CFG_SetSessionGetCb(HITLS_Config *config, const HITLS_SessionGetCb sessionGetCb)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->sessionGetCb = sessionGetCb;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_SetSessionRemoveCb(HITLS_Config *config, const HITLS_SessionRemoveCb sessionRemoveCb)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->sessionRemoveCb = sessionRemoveCb;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_SESSION_CACHE_CB */

#ifdef HITLS_TLS_FEATURE_CERT_MODE_CLIENT_VERIFY
int32_t HITLS_CFG_SetClientOnceVerifySupport(HITLS_Config *config, bool support)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    config->isSupportClientOnceVerify = support;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetClientOnceVerifySupport(HITLS_Config *config, bool *isSupport)
{
    if (config == NULL || isSupport == NULL) {
        return HITLS_NULL_INPUT;
    }

    *isSupport = config->isSupportClientOnceVerify;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_CERT_MODE_CLIENT_VERIFY */

#ifdef HITLS_TLS_FEATURE_FLIGHT
int32_t HITLS_CFG_SetFlightTransmitSwitch(HITLS_Config *config, bool isEnable)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->isFlightTransmitEnable = isEnable;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetFlightTransmitSwitch(const HITLS_Config *config, bool *isEnable)
{
    if (config == NULL || isEnable == NULL) {
        return HITLS_NULL_INPUT;
    }

    *isEnable = config->isFlightTransmitEnable;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_FLIGHT */

#ifdef HITLS_TLS_FEATURE_RECORD_SIZE_LIMIT
int32_t HITLS_CFG_SetRecordSizeLimit(HITLS_Config *config, uint16_t recordSize)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    if (recordSize < 64u || recordSize > REC_MAX_PLAIN_LENGTH + 1u) {
        return HITLS_CONFIG_INVALID_LENGTH;
    }
    config->recordSizeLimit = recordSize;

    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetRecordSizeLimit(HITLS_Config *config, uint16_t *recordSize)
{
    if (config == NULL || recordSize == NULL) {
        return HITLS_NULL_INPUT;
    }
    *recordSize = config->recordSizeLimit;

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_RECORD_SIZE_LIMIT */

#ifdef HITLS_TLS_FEATURE_MAX_SEND_FRAGMENT
int32_t HITLS_CFG_SetMaxSendFragment(HITLS_Config *config, uint16_t maxSendFragment)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    if (maxSendFragment > MAX_PLAINTEXT_LEN || maxSendFragment < MIN_MAX_SEND_FRAGMENT) {
        BSL_ERR_PUSH_ERROR(HITLS_CONFIG_INVALID_LENGTH);
        return HITLS_CONFIG_INVALID_LENGTH;
    }

    config->maxSendFragment = maxSendFragment;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetMaxSendFragment(const HITLS_Config *config, uint16_t *maxSendFragment)
{
    if (config == NULL || maxSendFragment == NULL) {
        return HITLS_NULL_INPUT;
    }
    *maxSendFragment = config->maxSendFragment;

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_MAX_SEND_FRAGMENT */

#ifdef HITLS_TLS_FEATURE_REC_INBUFFER_SIZE
int32_t HITLS_CFG_SetRecInbufferSize(HITLS_Config *config, uint32_t recInbufferSize)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    if (recInbufferSize > MAX_INBUFFER_SIZE || recInbufferSize < MIN_INBUFFER_SIZE) {
        BSL_ERR_PUSH_ERROR(HITLS_CONFIG_INVALID_LENGTH);
        return HITLS_CONFIG_INVALID_LENGTH;
    }

    config->recInbufferSize = recInbufferSize;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetRecInbufferSize(const HITLS_Config *config, uint32_t *recInbufferSize)
{
    if (config == NULL || recInbufferSize == NULL) {
        return HITLS_NULL_INPUT;
    }
    *recInbufferSize = config->recInbufferSize;

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_REC_INBUFFER_SIZE */

#ifdef HITLS_TLS_FEATURE_MODE
int32_t HITLS_CFG_SetModeSupport(HITLS_Config *config, uint32_t mode)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->modeSupport |= mode;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_ClearModeSupport(HITLS_Config *config, uint32_t mode)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->modeSupport &= (~mode);
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetModeSupport(const HITLS_Config *config, uint32_t *mode)
{
    if (config == NULL || mode == NULL) {
        return HITLS_NULL_INPUT;
    }

    *mode = config->modeSupport;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_MODE */

#ifdef HITLS_TLS_FEATURE_MODE_ASYNC
int32_t HITLS_CFG_SetAsyncCallback(HITLS_Config *config, HITLS_AsyncCallback callback, void *arg)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }
    if (callback == NULL && arg != NULL) {
        return HITLS_INVALID_INPUT;
    }
    config->asyncCallback = callback;
    config->asyncCallbackArg = arg;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetAsyncCallback(const HITLS_Config *config, HITLS_AsyncCallback *callback, void **arg)
{
    if (config == NULL || callback == NULL || arg == NULL) {
        return HITLS_NULL_INPUT;
    }
    *callback = config->asyncCallback;
    *arg = config->asyncCallbackArg;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_MODE_ASYNC */

#ifdef HITLS_TLS_FEATURE_CLIENT_HELLO_CB
int32_t HITLS_CFG_SetClientHelloCb(HITLS_Config *config, HITLS_ClientHelloCb callback, void *arg)
{
    if (config == NULL || callback == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->clientHelloCb = callback;
    config->clientHelloCbArg = arg;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_CLIENT_HELLO_CB */

#ifdef HITLS_TLS_MTC
int32_t HITLS_CFG_SetMtcSupport(HITLS_Config *config, bool enable)
{
    if (config == NULL) {
        return HITLS_NULL_INPUT;
    }

    config->isMtcSupport = enable;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_GetMtcSupport(const HITLS_Config *config, bool *enable)
{
    if (config == NULL || enable == NULL) {
        return HITLS_NULL_INPUT;
    }

    *enable = config->isMtcSupport;
    return HITLS_SUCCESS;
}

int32_t HITLS_CFG_SetRequestedTrustAnchorIds(HITLS_Config *config, const uint8_t *ids, uint32_t idsLen)
{
    if (config == NULL || (ids == NULL && idsLen > 0)) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    if (ids == NULL) {
        /* Clear: ClientHello omits the trust_anchors extension. */
        BSL_SAL_FREE(config->requestedTrustAnchorIds);
        config->requestedTrustAnchorIdsLen = 0;
        config->hasRequestedTrustAnchors = false;
        return HITLS_SUCCESS;
    }
    if (idsLen == 0) {
        /* Empty-list query: ClientHello sends an empty trust_anchors extension. */
        BSL_SAL_FREE(config->requestedTrustAnchorIds);
        config->requestedTrustAnchorIdsLen = 0;
        config->hasRequestedTrustAnchors = true;
        return HITLS_SUCCESS;
    }

    int32_t ret = TLS_MtcValidateTrustAnchorIdList(ids, idsLen, true);
    if (ret != HITLS_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    uint8_t *newIds = (uint8_t *)BSL_SAL_Dump(ids, idsLen);
    if (newIds == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
        return HITLS_MEMALLOC_FAIL;
    }
    BSL_SAL_FREE(config->requestedTrustAnchorIds);
    config->requestedTrustAnchorIds = newIds;
    config->requestedTrustAnchorIdsLen = idsLen;
    config->hasRequestedTrustAnchors = true;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_MTC */
