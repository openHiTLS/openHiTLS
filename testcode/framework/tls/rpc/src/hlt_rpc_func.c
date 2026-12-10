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

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <unistd.h>
#include "logger.h"
#include "process.h"
#include "hlt_type.h"
#include "hlt.h"
#include "hitls_dtls_cid.h"
#include "control_channel.h"
#include "channel_res.h"
#include "handle_cmd.h"
#include <string.h>

#define SUCCESS 0
#define HLT_ERROR (-1)

uint64_t g_cmdIndex = 0;
pthread_mutex_t g_cmdMutex = PTHREAD_MUTEX_INITIALIZER;

#define ASSERT_RETURN(condition, log) \
    do {                              \
        if (!(condition)) {           \
            LOG_ERROR(log);           \
            return HLT_ERROR;             \
        }                             \
    } while (0)

void InitCmdIndex(void)
{
    g_cmdIndex = 0;
}

static int WaitResult(CmdData *expectCmdData, int cmdIndex, const char *funcName)
{
    int ret;
    ret = snprintf(expectCmdData->id, sizeof(expectCmdData->id), "%d", cmdIndex);
    ASSERT_RETURN(ret >= 0 && ret < (int)sizeof(expectCmdData->id), "snprintf Error");
    ret = snprintf(expectCmdData->funcId, sizeof(expectCmdData->funcId), "%s", funcName);
    ASSERT_RETURN(ret >= 0 && ret < (int)sizeof(expectCmdData->funcId), "snprintf Error");

    // Receive the result.
    ret = WaitResultFromPeer(expectCmdData);
    ASSERT_RETURN(ret == SUCCESS, "WaitResultFromPeer Error");
    return SUCCESS;
}

int HLT_RpcProviderTlsNewCtx(HLT_Process *peerProcess, TLS_VERSION tlsVersion, bool isClient, char *providerPath,
    char (*providerNames)[MAX_PROVIDER_NAME_LEN], int32_t *providerLibFmts, int32_t providerCnt, char *attrName)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
   int result = HLT_ERROR;
    uint32_t offset = 0;

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsNewCtx");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data),
        "%" PRIu64 "|%s|%d|%d|",
        g_cmdIndex, __FUNCTION__, tlsVersion, isClient);
    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }
    offset += ret;
    if (providerCnt == 0 || providerNames == NULL || providerLibFmts == NULL) {
        if ((size_t)offset >= sizeof(dataBuf->data)) {
            LOG_ERROR("buffer overflow");
            goto cleanup;
        }
        ret = snprintf(dataBuf->data + offset, sizeof(dataBuf->data) - offset, "|");
        if (ret < 0 || ret >= (int)(sizeof(dataBuf->data) - offset)) {
            LOG_ERROR("snprintf Error");
            goto cleanup;
        }
        offset += ret;
    }

    for (int i = 0; i < providerCnt - 1; i++) {
        if ((size_t)offset >= sizeof(dataBuf->data)) {
            LOG_ERROR("buffer overflow");
            goto cleanup;
        }
        ret = snprintf(dataBuf->data + offset, sizeof(dataBuf->data) - offset, "%s,%d:", providerNames[i],
            providerLibFmts[i]);
        if (ret < 0 || ret >= (int)(sizeof(dataBuf->data) - offset)) {
            LOG_ERROR("snprintf Error");
            goto cleanup;
        }
        offset += ret;
    }
    if (providerCnt >= 1) {
        if ((size_t)offset >= sizeof(dataBuf->data)) {
            LOG_ERROR("buffer overflow");
            goto cleanup;
        }
        ret = snprintf(dataBuf->data + offset, sizeof(dataBuf->data) - offset, "%s,%d|", providerNames[providerCnt - 1],
            providerLibFmts[providerCnt - 1]);
        if (ret < 0 || ret >= (int)(sizeof(dataBuf->data) - offset)) {
            LOG_ERROR("snprintf Error");
            goto cleanup;
        }
        offset += ret;
    }
    if ((size_t)offset >= sizeof(dataBuf->data)) {
        LOG_ERROR("buffer overflow");
        goto cleanup;
    }
    if (attrName != NULL && strlen(attrName) > 0) {
        ret = snprintf(dataBuf->data + offset, sizeof(dataBuf->data) - offset, "%s|", attrName);
    } else {
        ret = snprintf(dataBuf->data + offset, sizeof(dataBuf->data) - offset, "|");
    }
    if (ret < 0 || ret >= (int)(sizeof(dataBuf->data) - offset)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }
    offset += ret;
    if ((size_t)offset >= sizeof(dataBuf->data)) {
        LOG_ERROR("buffer overflow");
        goto cleanup;
    }
    if (providerPath != NULL && strlen(providerPath) > 0) {
        ret = snprintf(dataBuf->data + offset, sizeof(dataBuf->data) - offset, "%s|", providerPath);
    } else {
        ret = snprintf(dataBuf->data + offset, sizeof(dataBuf->data) - offset, "|");
    }
    if (ret < 0 || ret >= (int)(sizeof(dataBuf->data) - offset)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }
    offset += ret;

    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }

    result = atoi(expectCmdData.paras[0]);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsNewCtx(HLT_Process *peerProcess, TLS_VERSION tlsVersion, bool isClient)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsNewCtx");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%d", g_cmdIndex, __FUNCTION__, tlsVersion, isClient);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }

    result = atoi(expectCmdData.paras[0]);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsSetCtx(HLT_Process *peerProcess, int ctxId, HLT_Ctx_Config *config)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag ==  1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsSetCtx");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data),
    "%" PRIu64 "|%s|%d|"
    "%u|%u|%s|%s|"
    "%s|%s|%s|%d|"
    "%d|%d|%d|%s|"
    "%s|%s|%s|%s|"
    "%s|%s|%s|%d|"
    "%d|%s|%d|%s|"
    "%s|%s|%s|%s|"
    "%s|%d|%d|"
    "%u|%d|%d|"
    "%d|%d|%d|"
    "%d|%u|%d|%d|"
    "%u|%d|%d|%s|"
    "%d|%d|%d",
    g_cmdIndex, __FUNCTION__, ctxId,
    config->minVersion, config->maxVersion, config->cipherSuites, config->tls13CipherSuites,
    config->pointFormats, config->groups, config->signAlgorithms, config->isSupportRenegotiation,
    config->isSupportClientVerify, config->isSupportNoClientCert, config->emsMode, config->eeCert,
    config->privKey, config->password, config->caCert, config->chainCert,
    config->signCert, config->signPrivKey, config->psk, config->isSupportSessionTicket,
    config->setSessionCache, config->ticketKeyCb, config->isFlightTransmitEnable, config->serverName,
    config->sniDealCb, config->sniArg, config->alpnList, config->alpnSelectCb,
    config->alpnUserData, config->securitylevel, config->isSupportDhAuto,
    config->keyExchMode, config->SupportType, config->isSupportPostHandshakeAuth,
    config->readAhead, config->needCheckKeyUsage, config->isSupportVerifyNone,
    config->allowClientRenegotiate, config->emptyRecordsNum, config->allowLegacyRenegotiate, config->isEncryptThenMac,
    config->modeSupport, config->isMiddleBoxCompat, config->isSupportDtlsCookieExchange, config->attrName,
    config->recordSizeLimit, config->isSupportConnectionId, config->forbidLegacyClientRenegotiate);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd,  peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Wait to receive the result.
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }

    result = atoi(expectCmdData.paras[0]);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsNewSsl(HLT_Process *peerProcess, int ctxId)
{
    int ret;
    uint64_t cmdIndex;
    CmdData expectCmdData = {0};
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag ==  1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsNewSsl");
        goto cleanup;
    }

    // Constructing Commands
    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, ctxId);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd,  peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Wait to receive the result.
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }

    result = atoi(expectCmdData.paras[0]);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsSetSsl(HLT_Process *peerProcess, int sslId, HLT_Ssl_Config *config)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag ==  1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsSetSsl");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%d|%d|%d",
                    g_cmdIndex, __FUNCTION__, sslId, config->sockFd, config->connType, config->connPort);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd,  peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Wait to receive the result.
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }

    result = atoi(expectCmdData.paras[0]);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsListen(HLT_Process *peerProcess, int sslId)
{
    int ret;
    uint64_t acceptId;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    srcProcess = GetProcess();

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsListen");
        goto cleanup;
    }

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    acceptId = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd,  peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }
    result = acceptId;

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsAccept(HLT_Process *peerProcess, int sslId)
{
    int ret;
    uint64_t acceptId;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    srcProcess = GetProcess();

    if (!(peerProcess->remoteFlag ==  1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsAccept");
        goto cleanup;
    }

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    acceptId = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd,  peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }
    result = acceptId;

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

static int BytesToHexString(const uint8_t *buf, uint8_t bufLen, char *hex, uint32_t hexLen)
{
    static const char hexTable[] = "0123456789abcdef";
    if ((bufLen > 0 && buf == NULL) || hex == NULL || hexLen < (uint32_t)bufLen * 2u + 1u) {
        return HLT_ERROR;
    }
    for (uint8_t i = 0; i < bufLen; i++) {
        hex[i * 2u] = hexTable[buf[i] >> 4u];
        hex[i * 2u + 1u] = hexTable[buf[i] & 0x0fu];
    }
    hex[(uint32_t)bufLen * 2u] = '\0';
    return SUCCESS;
}

int HLT_RpcTlsSetDtlsCid(HLT_Process *peerProcess, int sslId, const uint8_t *cid, uint8_t cidLen)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    CmdData expectCmdData = {0};
    char cidHex[HITLS_DTLS_CID_LOCAL_MAX_LEN * 2u + 1u] = {0};
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsSetDtlsCid");
        goto cleanup;
    }
    if (cidLen > HITLS_DTLS_CID_LOCAL_MAX_LEN || BytesToHexString(cid, cidLen, cidHex, sizeof(cidHex)) != SUCCESS) {
        LOG_ERROR("Invalid DTLS CID config");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%u|%s",
        g_cmdIndex, __FUNCTION__, sslId, cidLen, cidHex);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }

    result = atoi(expectCmdData.paras[0]);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsRequestConnectionId(HLT_Process *peerProcess, int sslId, uint8_t numCids)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    CmdData expectCmdData = {0};
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsRequestConnectionId");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%u",
        g_cmdIndex, __FUNCTION__, sslId, numCids);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }

    result = atoi(expectCmdData.paras[0]);

cleanup:
    free(dataBuf);
    return result;
}

int HLT_RpcGetTlsListenResult(int acceptId)
{
    int ret;
    CmdData expectCmdData = {0};
    ret = WaitResult(&expectCmdData, acceptId, "HLT_RpcTlsListen");
    ASSERT_RETURN(ret == SUCCESS, "WaitResult Error");
    return (int)strtol(expectCmdData.paras[0], NULL, 10); // Convert to a decimal number
}

int HLT_RpcGetTlsAcceptResult(int acceptId)
{
    int ret;
    char *endPtr = NULL;
    CmdData expectCmdData = {0};
    ret = WaitResult(&expectCmdData, acceptId, "HLT_RpcTlsAccept");
    ASSERT_RETURN(ret == SUCCESS, "WaitResult Error");
    return (int)strtol(expectCmdData.paras[0], &endPtr, 0);
}

int HLT_RpcTlsConnect(HLT_Process *peerProcess, int sslId)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag ==  1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsConnect");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd,  peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Waiting for the result returned by the peer
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }

    result = atoi(expectCmdData.paras[0]);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsConnectUnBlock(HLT_Process *peerProcess, int sslId)
{
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsConnect");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    int ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, "HLT_RpcTlsConnect", sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    result = cmdIndex;

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcGetTlsConnectResult(int cmdIndex)
{
    int ret;
    CmdData expectCmdData = {0};
    // Waiting for the result returned by the peer
    ret = WaitResult(&expectCmdData, cmdIndex, "HLT_RpcTlsConnect");
    ASSERT_RETURN(ret == SUCCESS, "WaitResult Error");

    return atoi(expectCmdData.paras[0]);
}

int HLT_RpcTlsRead(HLT_Process *peerProcess, int sslId, uint8_t *data, uint32_t bufSize, uint32_t *readLen)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsRead");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%u", g_cmdIndex, __FUNCTION__, sslId, bufSize);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Waiting for the result returned by the peer
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }

    // Parsing result
    ret = atoi(expectCmdData.paras[0]);
    if (ret == SUCCESS) {
        *readLen = atoi(expectCmdData.paras[1]);  // The first parameter indicates the read length.
        if (*readLen <= bufSize) {
            memcpy(data, expectCmdData.paras[2], *readLen);
        }
        // The second parameter indicates the content to be read.
    }

    result = ret;

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsReadUnBlock(HLT_Process *peerProcess, int sslId, uint8_t *data, uint32_t bufSize, uint32_t *readLen)
{
    (void)data;
    (void)readLen;
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsRead");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%u", g_cmdIndex, "HLT_RpcTlsRead", sslId, bufSize);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    result = cmdIndex;

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcGetTlsReadResult(int cmdIndex, uint8_t *data, uint32_t bufSize, uint32_t *readLen)
{
    int ret;
    char *endPtr = NULL;
    CmdData expectCmdData = {0};
    ret = WaitResult(&expectCmdData, cmdIndex, "HLT_RpcTlsRead");
    ASSERT_RETURN(ret == SUCCESS, "WaitResult Error");

    // Parsing result
    ret = (int)strtol(expectCmdData.paras[0], &endPtr, 0);
    if (ret == SUCCESS) {
        *readLen = (int)strtol(expectCmdData.paras[1], &endPtr, 0); // The first parameter indicates the read length.
        // The second parameter indicates the content to be read.
        if (*readLen <= bufSize) {
            memcpy(data, expectCmdData.paras[2], *readLen);
        }
    }
    return ret;
}

int HLT_RpcTlsWrite(HLT_Process *peerProcess, int sslId, uint8_t *data, uint32_t bufSize)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsWrite");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%u|%s",
                    g_cmdIndex, __FUNCTION__, sslId, bufSize, data);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Waiting for the result returned by the peer
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = atoi(expectCmdData.paras[0]);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsWriteUnBlock(HLT_Process *peerProcess, int sslId, uint8_t *data, uint32_t bufSize)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsWrite");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%u|%s",
                    g_cmdIndex, "HLT_RpcTlsWrite", sslId, bufSize, data);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Do not wait for the result returned by the peer.
    result = cmdIndex;

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcGetTlsWriteResult(int cmdIndex)
{
    int ret;
    CmdData expectCmdData = {0};

    ret = WaitResult(&expectCmdData, cmdIndex, "HLT_RpcTlsWrite");
    ASSERT_RETURN(ret == SUCCESS, "WaitResult Error");
    return (int)strtol(expectCmdData.paras[0], NULL, 10); // Convert to a decimal number
}

int HLT_RpcTlsRenegotiate(HLT_Process *peerProcess, int sslId)
{
    int ret;
    uint64_t cmdIndex;
    char *endPtr = NULL;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    CmdData expectCmdData = {0};
    srcProcess = GetProcess();

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsRenegotiate");
        goto cleanup;
    }

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }
    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = (int)strtol(expectCmdData.paras[0], &endPtr, 0);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}


int HLT_RpcTlsVerifyClientPostHandshake(HLT_Process *peerProcess, int sslId)
{
    int ret;
    uint64_t cmdIndex;
    char *endPtr = NULL;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    CmdData expectCmdData = {0};
    srcProcess = GetProcess();

    if (!(peerProcess->remoteFlag ==  1)) {
        LOG_ERROR("Only Remote Process Support Call RpcTlsVerifyClientPostHandshake");
        goto cleanup;
    }

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd,  peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }
    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = (int)strtol(expectCmdData.paras[0], &endPtr, 0);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcDataChannelConnect(HLT_Process *peerProcess, DataChannelParam *channelParam)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcDataChannelConnect");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%d|%d", g_cmdIndex, __FUNCTION__,
                    channelParam->type, channelParam->port, channelParam->isBlock);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Waiting for the result returned by the peer
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }

    result = atoi(expectCmdData.paras[0]);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcDataChannelBind(HLT_Process *peerProcess, DataChannelParam *channelParam)
{
    int ret;
    uint64_t bindId;
    Process *srcProcess = NULL;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    if (!(peerProcess->remoteFlag ==  1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcDataChannelBind");
        goto cleanup;
    }
    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%d|%d|%d", g_cmdIndex, __FUNCTION__,
                    channelParam->type, channelParam->port, channelParam->isBlock, channelParam->bindFd);
    dataBuf->dataLen = strlen(dataBuf->data);
    bindId = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);
    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }
    ret = ControlChannelWrite(srcProcess->controlChannelFd,  peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Waiting for the result returned by the peer
    ret = WaitResult(&expectCmdData, bindId, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    channelParam->port = atoi(expectCmdData.paras[1]);
    result = atoi(expectCmdData.paras[0]);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcDataChannelAccept(HLT_Process *peerProcess, DataChannelParam *channelParam)
{
    int ret;
    uint64_t acceptId;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcDataChannelAccept");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%d|%d|%d", g_cmdIndex, __FUNCTION__,
                    channelParam->type, channelParam->port, channelParam->isBlock, channelParam->bindFd);
    dataBuf->dataLen = strlen(dataBuf->data);
    acceptId = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }
    result = acceptId;

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcGetAcceptFd(int acceptId)
{
    int ret;
    CmdData expectCmdData = {0};

    ret = WaitResult(&expectCmdData, acceptId, "HLT_RpcDataChannelAccept");
    ASSERT_RETURN(ret == SUCCESS, "WaitResult Error");

    return atoi(expectCmdData.paras[0]);
}

int HLT_RpcTlsRegCallback(HLT_Process *peerProcess, TlsCallbackType type)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }

    int result = HLT_ERROR;

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsRegCallback");
        goto cleanup;
    }

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, type);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = atoi(expectCmdData.paras[0]);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcProcessExit(HLT_Process *peerProcess)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    srcProcess = GetProcess();

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcProcessExit");
        goto cleanup;
    }

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, peerProcess->connFd);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = SUCCESS;

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsGetStatus(HLT_Process *peerProcess, int sslId)
{
    ASSERT_RETURN(peerProcess != NULL, "HLT_RpcTlsGetStatus Parameter Error");
    ASSERT_RETURN(peerProcess->remoteFlag == 1, "Only Remote Process Support Call HLT_RpcTlsGetStatus");

    int ret;
    uint64_t cmdIndex;
    char *endPtr = NULL;
    Process *srcProcess;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    srcProcess = GetProcess();

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = (int)strtol(expectCmdData.paras[0], &endPtr, 0);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsGetAlertFlag(HLT_Process *peerProcess, int sslId)
{
    ASSERT_RETURN(peerProcess != NULL, "HLT_RpcTlsGetAlertFlag Parameter Error");
    ASSERT_RETURN(peerProcess->remoteFlag == 1, "Only Remote Process Support Call HLT_RpcProcessExit");

    int ret;
    uint64_t cmdIndex;
    char *endPtr = NULL;
    Process *srcProcess;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    srcProcess = GetProcess();

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = (int)strtol(expectCmdData.paras[0], &endPtr, 0);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsGetAlertLevel(HLT_Process *peerProcess, int sslId)
{
    ASSERT_RETURN(peerProcess != NULL, "HLT_RpcTlsGetAlertLevel Parameter Error");
    ASSERT_RETURN(peerProcess->remoteFlag == 1, "Only Remote Process Support Call HLT_RpcTlsGetAlertLevel");

    int ret;
    uint64_t cmdIndex;
    char *endPtr = NULL;
    Process *srcProcess;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    srcProcess = GetProcess();

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = (int)strtol(expectCmdData.paras[0], &endPtr, 0);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsGetAlertDescription(HLT_Process *peerProcess, int sslId)
{
    ASSERT_RETURN(peerProcess != NULL, "HLT_RpcTlsGetAlertDescription Parameter Error");
    ASSERT_RETURN(peerProcess->remoteFlag == 1, "Only Remote Process Support Call HLT_RpcTlsGetAlertDescription");

    int ret;
    uint64_t cmdIndex;
    char *endPtr = NULL;
    Process *srcProcess;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    srcProcess = GetProcess();

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (ret != SUCCESS) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = (int)strtol(expectCmdData.paras[0], &endPtr, 0);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsClose(HLT_Process *peerProcess, int sslId)
{
    int ret;
    uint64_t cmdIndex;
    char *endPtr = NULL;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    CmdData expectCmdData = {0};
    srcProcess = GetProcess();

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsClose");
        goto cleanup;
    }

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (ret != SUCCESS) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }
    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (!(ret == SUCCESS)) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = (int)strtol(expectCmdData.paras[0], &endPtr, 0);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcFreeResFormSsl(HLT_Process *peerProcess, int sslId)
{
    int ret;
    uint64_t cmdIndex;
    char *endPtr = NULL;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    CmdData expectCmdData = {0};
    srcProcess = GetProcess();

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcFreeResFormSsl");
        goto cleanup;
    }

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (ret != SUCCESS) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }
    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (ret != SUCCESS) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = (int)strtol(expectCmdData.paras[0], &endPtr, 0);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcSctpClose(HLT_Process *peerProcess, int fd)
{
    int ret;
    uint64_t cmdIndex;
    char *endPtr = NULL;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    CmdData expectCmdData = {0};
    srcProcess = GetProcess();

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcSctpClose");
        goto cleanup;
    }

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, fd);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (ret != SUCCESS) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }
    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (ret != SUCCESS) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = (int)strtol((const char *)expectCmdData.paras[0], &endPtr, 0);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcCloseFd(HLT_Process *peerProcess, int fd, int linkType)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    srcProcess = GetProcess();

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcCloseFd");
        goto cleanup;
    }
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%d", g_cmdIndex, __FUNCTION__, fd, linkType);

    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (ret != SUCCESS) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }
    // The close fd does not need to wait for the result.
    result = ret;

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsSetMtu(HLT_Process *peerProcess, int sslId, uint16_t mtu)
{
    int ret;
    uint64_t cmdIndex;
    char *endPtr = NULL;
    Process *srcProcess = NULL;
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    CmdData expectCmdData = {0};
    srcProcess = GetProcess();

    if (!(peerProcess->remoteFlag == 1)) {
        LOG_ERROR("Only Remote Process Support Call HLT_RpcTlsSetMtu");
        goto cleanup;
    }
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d|%d", g_cmdIndex, __FUNCTION__, sslId, mtu);

    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (ret != SUCCESS) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }
    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (ret != SUCCESS) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = (int)strtol(expectCmdData.paras[0], &endPtr, 0);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

int HLT_RpcTlsGetErrorCode(HLT_Process *peerProcess, int sslId)
{
    ASSERT_RETURN(peerProcess != NULL, "HLT_RpcTlsGetStatus Parameter Error");
    ASSERT_RETURN(peerProcess->remoteFlag == 1, "Only Remote Process Support Call HLT_RpcTlsGetErrorCode");

    int ret;
    uint64_t cmdIndex;
    char *endPtr = NULL;
    Process *srcProcess;
    CmdData expectCmdData = {0};
    /* Allocate buffer on heap to avoid stack overflow (20KB is too large for stack) */
    ControlChannelBuf *dataBuf = (ControlChannelBuf *)malloc(sizeof(ControlChannelBuf));
    if (dataBuf == NULL) {
        LOG_ERROR("Failed to allocate ControlChannelBuf");
        return HLT_ERROR;
    }
    int result = HLT_ERROR;
    srcProcess = GetProcess();

    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf(dataBuf->data, sizeof(dataBuf->data), "%" PRIu64 "|%s|%d", g_cmdIndex, __FUNCTION__, sslId);
    dataBuf->dataLen = strlen(dataBuf->data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);

    if (ret < 0 || ret >= (int)sizeof(dataBuf->data)) {
        LOG_ERROR("snprintf Error");
        goto cleanup;
    }

    ret = ControlChannelWrite(srcProcess->controlChannelFd, peerProcess->srcDomainPath, dataBuf);
    if (ret != SUCCESS) {
        LOG_ERROR("ControlChannelWrite Error");
        goto cleanup;
    }

    // Waiting for the result
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    if (ret != SUCCESS) {
        LOG_ERROR("WaitResult Error");
        goto cleanup;
    }
    result = (int)strtol(expectCmdData.paras[0], &endPtr, 0);

cleanup:
    if (dataBuf != NULL) {
        free(dataBuf);
    }
    return result;
}

static char *Convert2Hex(char *buf, size_t len)
{
    static char ret[1024] = {0};
    memset(ret, 0, 1024);
    if (buf == NULL || len == 0) {
        strcpy(ret, "NULL");
        return ret;
    }
    for (size_t i = 0; i < len; ++i) {
        sprintf(&ret[i * 2], "%02x", buf[i]);
    }
    return ret;
}

static char *Convert2String(ExportMaterialParam *data)
{
    const char *temp = "outLen=%zu label=%s labelLen=%zu context=%s contextLen=%zu useContext=%d";
    const int bufNum = 2;
    char *buf = (char *)calloc(MAX_EXPORT_MATERIAL_BUF * bufNum, 1);
    if (buf == NULL) {
        return NULL;
    }
    char hexLabel[MAX_EXPORT_MATERIAL_BUF] = {0};
    strcpy(hexLabel, Convert2Hex(data->label, data->labelLen));
    char hexContext[MAX_EXPORT_MATERIAL_BUF] = {0};
    strcpy(hexContext, Convert2Hex(data->context, data->contextLen));
    int n = snprintf(buf, MAX_EXPORT_MATERIAL_BUF * bufNum, temp,
        data->outLen, hexLabel, data->labelLen, hexContext, data->contextLen, data->useContext);
    int32_t ret = (n < 0 || (size_t)n >= (size_t)(MAX_EXPORT_MATERIAL_BUF * bufNum)) ? -1 : 0;
    if (ret < 0) {
        free(buf);
        return NULL;
    }
    return buf;
}

int HLT_RpcTlsWriteExportMaterial(HLT_Process* peerProcess, int sslId, ExportMaterialParam *param)
{
    int ret;
    uint64_t cmdIndex;
    Process *srcProcess = NULL;
    CmdData expectCmdData = {0};
    ControlChannelBuf dataBuf;
    char *buf = Convert2String(param);
    if (buf == NULL) {
        return -1;
    }

    ASSERT_RETURN(peerProcess->remoteFlag ==  1, "Only Remote Process Support Call HLT_RpcTlsWriteExportMaterial");

    srcProcess = GetProcess();
    pthread_mutex_lock(&g_cmdMutex);
    ret = snprintf((char *)dataBuf.data, sizeof(dataBuf.data), "%" PRIu64 "|%s|%d|%s",
                    g_cmdIndex, __FUNCTION__, sslId, buf);
    dataBuf.dataLen = strlen((const char *)dataBuf.data);
    cmdIndex = g_cmdIndex;
    g_cmdIndex++;
    pthread_mutex_unlock(&g_cmdMutex);
    free(buf);

    ASSERT_RETURN(ret > 0 && ret < (int)sizeof(dataBuf.data), "snprintf Error");

    ret = ControlChannelWrite(srcProcess->controlChannelFd,  peerProcess->srcDomainPath, &dataBuf);
    ASSERT_RETURN(ret == SUCCESS, "ControlChannelWrite Error");

    // Waiting for the result returned by the peer
    ret = WaitResult(&expectCmdData, cmdIndex, __FUNCTION__);
    ASSERT_RETURN(ret == SUCCESS, "WaitResult Error");
    return atoi((const char *)expectCmdData.paras[0]);
}
