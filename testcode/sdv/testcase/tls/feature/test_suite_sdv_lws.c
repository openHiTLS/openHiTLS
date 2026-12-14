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
#include "hitls_build.h"
#include "hlt_socket.h"
#include <errno.h>
#ifdef _WIN32
#define LwsPoll WSAPoll
#define LWS_RECV_FLAGS 0
#else
#include <netinet/tcp.h>
#include <poll.h>
#define LwsPoll poll
#define LWS_RECV_FLAGS MSG_TRUNC
#endif
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "bsl_errno.h"
#include "bsl_list.h"
#include "bsl_obj.h"
#include "bsl_params.h"
#include "bsl_sal.h"
#include "cert_callback.h"
#include "crypt_eal_cipher.h"
#include "crypt_eal_codecs.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "crypt_errno.h"
#include "crypt_params_key.h"
#include "frame_link.h"
#include "frame_tls.h"
#include "hitls.h"
#include "hitls_alpn.h"
#include "hitls_cert.h"
#include "hitls_config.h"
#include "hitls_error.h"
#include "hitls_func.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_crl.h"
#include "hitls_pki_csr.h"
#include "hitls_pki_errno.h"
#include "hitls_pki_types.h"
#include "hitls_pki_utils.h"
#include "hitls_pki_x509.h"
#include "hitls_session.h"
#include "hitls_sni.h"
#include "hitls_x509_store_local.h"
#include "hitls_x509_verify.h"
#include "hlt.h"
#include "hlt_type.h"
#include "sal_file.h"
#include "socket_common.h"
#include "tls.h"
/* END_HEADER */

#define LWS_VERIFY_TIME         1894708800
#define LWS_IO_TIMEOUT_MS       5000
#define LWS_SHUTDOWN_TIMEOUT_MS 3000
#define LWS_READ_TIMEOUT_MS     2000
#define LWS_WRITE_TIMEOUT_MS    10000
#define LWS_BLOCK_SIZE          4096
#define LWS_MAX_BLOCKS          4096
#define LWS_DGRAM_QUEUE_SIZE    16
#define LWS_DGRAM_MTU           1200
#define LWS_CERT_DIR            "../testdata/tls/certificate/pem/lws_compat/"
#define LWS_ROOT                LWS_CERT_DIR "root.pem"
#define LWS_INTER               LWS_CERT_DIR "inter.pem"
#define LWS_SERVER              LWS_CERT_DIR "server.pem"
#define LWS_SERVER_KEY          LWS_CERT_DIR "server.key.pem"
#define LWS_SELF                LWS_CERT_DIR "self.pem"
#define LWS_SELF_KEY            LWS_CERT_DIR "self.key.pem"
#define LWS_DIRECT              LWS_CERT_DIR "direct.pem"
#define LWS_BAD_INTER           LWS_CERT_DIR "inter_not_ca.pem"
#define LWS_BAD_SERVER          LWS_CERT_DIR "server_bad_inter.pem"
#define LWS_FUTURE_SERVER       LWS_CERT_DIR "server_future.pem"
#define LWS_EXPIRED_SERVER      LWS_CERT_DIR "server_expired.pem"

typedef struct {
    uint32_t id;
    int32_t allowError;
    int32_t firstError;
    int32_t lastError;
    int32_t storeError;
    int32_t callbackCount;
    int32_t clearResult;
    int32_t successDecision;
    uint32_t chainCount;
    uint32_t skiCount;
    uint32_t akiCount;
    uint32_t copiedAkiLen;
    uint8_t copiedAki[64];
    uint8_t lastAki[64];
    uint32_t lastAkiLen;
    bool leafMissingSki;
    bool authorityIssuer;
    uint32_t delivered;
    HITLS_Ctx *ctx;
} LwsVerifyTrace;

static HITLS_Config *LwsNewConfig(int version)
{
    if (version == HITLS_VERSION_TLS12) {
        return HITLS_CFG_NewTLS12Config();
    }
    if (version == HITLS_VERSION_TLS13) {
        return HITLS_CFG_NewTLS13Config();
    }
    return NULL;
}

static void LwsObserveFailedChain(HITLS_X509_StoreCtx *storeCtx, LwsVerifyTrace *trace)
{
    HITLS_X509_List *chain = NULL;
    if (trace->chainCount != 0 ||
        HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_GET_CERT_CHAIN, &chain, sizeof(chain)) !=
            HITLS_PKI_SUCCESS ||
        chain == NULL) {
        return;
    }
    trace->chainCount = BSL_LIST_COUNT(chain);
    for (BslListNode *node = BSL_LIST_FirstNode(chain); node != NULL; node = BSL_LIST_GetNextNode(chain, node)) {
        HITLS_X509_Cert *cert = BSL_LIST_GetData(node);
        HITLS_X509_ExtSki ski = {0};
        HITLS_X509_ExtAki aki = {0};
        if (HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_SKI, &ski, sizeof(ski)) == HITLS_PKI_SUCCESS) {
            trace->skiCount++;
        } else if (node == BSL_LIST_FirstNode(chain)) {
            trace->leafMissingSki = true;
        }
        if (HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_AKI, &aki, sizeof(aki)) == HITLS_PKI_SUCCESS) {
            trace->akiCount++;
            if (trace->copiedAkiLen == 0 && aki.kid.dataLen <= sizeof(trace->copiedAki)) {
                trace->copiedAkiLen = aki.kid.dataLen;
                (void)memcpy(trace->copiedAki, aki.kid.data, aki.kid.dataLen);
            }
            if (aki.kid.dataLen > 0 && aki.kid.dataLen <= sizeof(trace->lastAki)) {
                memcpy(trace->lastAki, aki.kid.data, aki.kid.dataLen);
                trace->lastAkiLen = aki.kid.dataLen;
            }
            trace->authorityIssuer |= aki.issuerName != NULL && BSL_LIST_COUNT(aki.issuerName) != 0;
            HITLS_X509_ClearAuthorityKeyId(&aki);
        }
    }
}

static int32_t LwsVerifyCb(int32_t err, HITLS_X509_StoreCtx *storeCtx)
{
    HITLS_Ctx *ctx = NULL;
    LwsVerifyTrace *trace = NULL;
    int32_t storeError = HITLS_PKI_SUCCESS;

    if (HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_GET_USR_DATA, &ctx, sizeof(ctx)) != HITLS_PKI_SUCCESS ||
        ctx == NULL) {
        return err;
    }
    trace = HITLS_GetUserData(ctx);
    if (trace == NULL || trace->ctx != ctx) {
        return err;
    }
    trace->callbackCount++;
    if (HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_GET_ERROR, &storeError, sizeof(storeError)) !=
        HITLS_PKI_SUCCESS) {
        return HITLS_X509_ERR_INVALID_PARAM;
    }
    if (err != HITLS_PKI_SUCCESS && trace->firstError == HITLS_PKI_SUCCESS) {
        trace->firstError = err;
        trace->storeError = storeError;
    }
    if (err != HITLS_PKI_SUCCESS) {
        trace->lastError = err;
    }
    if (err == HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY || err == HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND) {
        LwsObserveFailedChain(storeCtx, trace);
    }
    if (err != trace->allowError) {
        return err;
    }
    if (err != HITLS_PKI_SUCCESS) {
        int32_t ok = HITLS_PKI_SUCCESS;
        trace->clearResult = HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_ERROR, &ok, sizeof(ok));
    }
    return trace->successDecision;
}

typedef struct {
    const char *ca;
    const char *cert;
    const char *chain;
    const char *key;
    char *host;
    const char *crl;
} LwsVerifyInput;

typedef struct {
    const LwsVerifyInput *input;
    const LwsVerifyInput *control;
} LwsVerifyCase;

static const LwsVerifyInput g_lwsValid = {LWS_ROOT, LWS_SERVER, LWS_INTER, LWS_SERVER_KEY, "a.test", NULL};
static const LwsVerifyInput g_lwsSelf = {NULL, LWS_SELF, NULL, LWS_SELF_KEY, "a.test", NULL};
static const LwsVerifyInput g_lwsTrustedSelf = {LWS_SELF, LWS_SELF, NULL, LWS_SELF_KEY, "a.test", NULL};
static const LwsVerifyInput g_lwsDirect = {NULL, LWS_DIRECT, LWS_ROOT, LWS_SERVER_KEY, "a.test", NULL};
static const LwsVerifyInput g_lwsTrustedDirect = {LWS_ROOT, LWS_DIRECT, LWS_ROOT, LWS_SERVER_KEY, "a.test", NULL};
static const LwsVerifyInput g_lwsNoRoot = {NULL, LWS_SERVER, LWS_INTER, LWS_SERVER_KEY, "a.test", NULL};
static const LwsVerifyInput g_lwsLocalIssuer = {LWS_INTER, LWS_SERVER, NULL, LWS_SERVER_KEY, "a.test", NULL};
static const LwsVerifyInput g_lwsLocalChain = {
    LWS_CERT_DIR "root_inter.pem", LWS_SERVER, NULL, LWS_SERVER_KEY, "a.test", NULL};
static const LwsVerifyInput g_lwsWrongHost = {LWS_ROOT, LWS_SERVER, LWS_INTER, LWS_SERVER_KEY, "b.test", NULL};
static const LwsVerifyInput g_lwsFuture = {LWS_ROOT, LWS_FUTURE_SERVER, LWS_INTER, LWS_SERVER_KEY, "a.test", NULL};
static const LwsVerifyInput g_lwsExpired = {LWS_ROOT, LWS_EXPIRED_SERVER, LWS_INTER, LWS_SERVER_KEY, "a.test", NULL};
static const LwsVerifyInput g_lwsBadIssuer = {LWS_ROOT, LWS_BAD_SERVER, LWS_BAD_INTER, LWS_SERVER_KEY, "a.test", NULL};

static FRAME_LinkObj *LwsCreateClient(HITLS_Config *config, const char *ca)
{
    if (ca != NULL && HITLS_CFG_LoadVerifyFile(config, ca) != HITLS_SUCCESS) {
        return NULL;
    }
    return FRAME_CreateLinkBase(config, BSL_UIO_TCP, false);
}

static FRAME_LinkObj *LwsCreateServer(int version, const LwsVerifyInput *input, HITLS_Config **config)
{
    const char *chainFile = input->chain;
    *config = LwsNewConfig(version);
    if (*config == NULL || HITLS_CFG_SetSessionTicketSupport(*config, false) != HITLS_SUCCESS ||
        HITLS_CFG_LoadCertFile(*config, input->cert, TLS_PARSE_FORMAT_PEM) != HITLS_SUCCESS ||
        HITLS_CFG_LoadKeyFile(*config, input->key, TLS_PARSE_FORMAT_PEM) != HITLS_SUCCESS) {
        return NULL;
    }
    FRAME_LinkObj *server = FRAME_CreateLinkBase(*config, BSL_UIO_TCP, false);
    if (server == NULL || chainFile == NULL) {
        return server;
    }
    HITLS_Config *cfg = &server->ssl->config.tlsConfig;
    HITLS_CERT_X509 *chainCert = HITLS_CFG_ParseCert(cfg, (const uint8_t *)chainFile, strlen(chainFile) + 1,
                                                     TLS_PARSE_TYPE_FILE, TLS_PARSE_FORMAT_PEM);
    if (chainCert == NULL || HITLS_CFG_AddExtraChainCert(cfg, chainCert) != HITLS_SUCCESS) {
        FRAME_FreeLink(server);
        return NULL;
    }
    return server;
}

static int32_t LwsConfigureClient(FRAME_LinkObj *client, LwsVerifyTrace *trace, char *host)
{
    int64_t when = LWS_VERIFY_TIME;
    uint8_t ip[16];
    bool literal = host && (inet_pton(AF_INET, host, ip) == 1 || inet_pton(AF_INET6, host, ip) == 1);
    if (HITLS_X509_StoreCtxCtrl(HITLS_GetCertStore(client->ssl), HITLS_X509_STORECTX_SET_TIME, &when, sizeof(when)) !=
            HITLS_PKI_SUCCESS ||
        HITLS_SetVerifyNoneSupport(client->ssl, false) != HITLS_SUCCESS ||
        (!literal && HITLS_SetServerName(client->ssl, (uint8_t *)"a.test", 6) != HITLS_SUCCESS)) {
        return HITLS_INTERNAL_EXCEPTION;
    }
    trace->ctx = client->ssl;
    trace->clearResult = HITLS_PKI_SUCCESS;
    if (HITLS_SetUserData(client->ssl, trace) != HITLS_SUCCESS ||
        HITLS_SetVerifyCb(client->ssl, (HITLS_VerifyCb)LwsVerifyCb) != HITLS_SUCCESS ||
        (host != NULL && HITLS_SetHost(client->ssl, host) != HITLS_SUCCESS)) {
        return HITLS_INTERNAL_EXCEPTION;
    }
    return HITLS_SUCCESS;
}

static int32_t LwsCheckFrameData(FRAME_LinkObj *client, FRAME_LinkObj *server, int version, LwsVerifyTrace *trace)
{
    uint16_t clientVersion = 0;
    uint16_t serverVersion = 0;
    uint32_t id = trace->id + 1;
    uint32_t received = 0;
    uint32_t count = 0;
    HITLS_ERROR verify = (HITLS_ERROR)-1;

    ASSERT_EQ(HITLS_GetNegotiatedVersion(client->ssl, &clientVersion), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetNegotiatedVersion(server->ssl, &serverVersion), HITLS_SUCCESS);
    ASSERT_EQ(clientVersion, version);
    ASSERT_EQ(serverVersion, version);
    ASSERT_EQ(HITLS_GetVerifyResult(client->ssl, &verify), HITLS_SUCCESS);
    ASSERT_EQ(verify, HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_Write(client->ssl, (uint8_t *)&id, sizeof(id), &count), HITLS_SUCCESS);
    ASSERT_EQ(count, sizeof(id));
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Read(server->ssl, (uint8_t *)&received, sizeof(received), &count), HITLS_SUCCESS);
    ASSERT_EQ(count, sizeof(id));
    ASSERT_EQ(received, id);
    trace->delivered++;

    ASSERT_EQ(HITLS_Write(server->ssl, (uint8_t *)&received, sizeof(received), &count), HITLS_SUCCESS);
    ASSERT_EQ(count, sizeof(id));
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    received = 0;
    ASSERT_EQ(HITLS_Read(client->ssl, (uint8_t *)&received, sizeof(received), &count), HITLS_SUCCESS);
    ASSERT_EQ(count, sizeof(id));
    ASSERT_EQ(received, id);
    return HITLS_SUCCESS;

EXIT:
    return HITLS_INTERNAL_EXCEPTION;
}

static int32_t LwsRunWithConfig(HITLS_Config *clientConfig, int version, const LwsVerifyInput *input,
                                LwsVerifyTrace *trace)
{
    HITLS_Config *serverConfig = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    int32_t ret = HITLS_INTERNAL_EXCEPTION;

    ASSERT_TRUE(clientConfig != NULL);
    ASSERT_EQ(HITLS_CFG_SetSessionTicketSupport(clientConfig, false), HITLS_SUCCESS);
    client = LwsCreateClient(clientConfig, input->ca);
    server = LwsCreateServer(version, input, &serverConfig);
    ASSERT_TRUE(client != NULL && server != NULL);
    if (input->crl != NULL) {
        ASSERT_EQ(HITLS_LoadCrlFile(client->ssl, input->crl, TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_SetVerifyFlags(client->ssl, HITLS_X509_VFY_FLAG_CRL_DEV), HITLS_SUCCESS);
    }
    ASSERT_EQ(LwsConfigureClient(client, trace, input->host), HITLS_SUCCESS);
    ret = FRAME_CreateConnection(client, server, true, HS_STATE_BUTT);
    if (ret == HITLS_SUCCESS) {
        ret = LwsCheckFrameData(client, server, version, trace);
    }

EXIT:
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(serverConfig);
    return ret;
}

static int32_t LwsRunConnection(int version, const LwsVerifyInput *input, LwsVerifyTrace *trace)
{
    HITLS_Config *cfg = LwsNewConfig(version);
    int32_t ret = LwsRunWithConfig(cfg, version, input, trace);
    HITLS_CFG_FreeConfig(cfg);
    return ret;
}

typedef struct {
    int32_t decision;
    int32_t calls;
} LwsAppVerifyState;

static int32_t LwsAppVerifyCb(HITLS_CERT_StoreCtx *storeCtx, void *arg)
{
    LwsAppVerifyState *state = arg;
    (void)storeCtx;
    state->calls++;
    return state->decision;
}

static int32_t LwsRunAppVerify(int version, int32_t decision, LwsAppVerifyState *state)
{
    HITLS_Config *clientConfig = LwsNewConfig(version);
    HITLS_Config *serverConfig = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    int32_t ret = HITLS_INTERNAL_EXCEPTION;

    if (clientConfig == NULL) {
        goto EXIT;
    }
    state->decision = decision;
    if (HITLS_CFG_SetCertVerifyCb(clientConfig, LwsAppVerifyCb, state) != HITLS_SUCCESS) {
        goto EXIT;
    }
    client = LwsCreateClient(clientConfig, LWS_ROOT);
    server = LwsCreateServer(version, &g_lwsValid, &serverConfig);
    if (client == NULL || server == NULL || HITLS_SetHost(client->ssl, "a.test") != HITLS_SUCCESS) {
        goto EXIT;
    }
    ret = FRAME_CreateConnection(client, server, true, HS_STATE_BUTT);
    if (ret == HITLS_SUCCESS) {
        LwsVerifyTrace marker = {.id = 101};
        ret = LwsCheckFrameData(client, server, version, &marker);
    }

EXIT:
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    return ret;
}

typedef struct {
    HITLS_Config *serverConfig;
    FRAME_LinkObj *client;
    FRAME_LinkObj *server;
    LwsVerifyTrace trace;
    int32_t result;
} LwsScopeLink;

static int32_t LwsOpenScopeLink(LwsScopeLink *link, HITLS_Config *shared, int version, HITLS_Config *trust)
{
    link->client = LwsCreateClient(shared, NULL);
    link->server = LwsCreateServer(version, &g_lwsSelf, &link->serverConfig);
    ASSERT_TRUE(link->client != NULL && link->server != NULL);
    if (trust != NULL) {
        ASSERT_EQ(HITLS_SetVerifyStore(link->client->ssl, HITLS_CFG_GetCertStore(trust), true), HITLS_SUCCESS);
    }
    return LwsConfigureClient(link->client, &link->trace, g_lwsSelf.host);

EXIT:
    return HITLS_INTERNAL_EXCEPTION;
}

static void LwsFreeScopeLink(LwsScopeLink *link)
{
    FRAME_FreeLink(link->client);
    FRAME_FreeLink(link->server);
    HITLS_CFG_FreeConfig(link->serverConfig);
}

/* @
 * @test  SDV_TLS_LWS_VERIFY_SCOPE_TC002
 * @title Connection verify callbacks remain scoped with a shared configuration.
 * @precon A self-issued server certificate is available.
 * @brief Create allow and strict clients and interleave their handshakes. Retry strict and trusted clients.
 * @expect Only the allow and explicitly trusted connections succeed.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_VERIFY_SCOPE_TC002(int version, int scenario)
{
    HITLS_Config *shared = NULL;
    HITLS_Config *trust = NULL;
    LwsScopeLink allowed = {.trace = {.id = 1, .allowError = HITLS_X509_ERR_VFY_SELF_ISSUED_CERT_IN_CHAIN}};
    LwsScopeLink strict = {.trace = {.id = 2}};
    LwsScopeLink retry = {.trace = {.id = 3}};
    LwsScopeLink trusted = {.trace = {.id = 4}};
    LwsScopeLink *first = scenario == 1 ? &allowed : &strict;
    LwsScopeLink *second = scenario == 1 ? &strict : &allowed;

    HitlsInit();
    ASSERT_TRUE(scenario == 1 || scenario == 2);
    shared = LwsNewConfig(version);
    ASSERT_TRUE(shared != NULL);
    ASSERT_EQ(HITLS_CFG_SetSessionTicketSupport(shared, false), HITLS_SUCCESS);
    ASSERT_EQ(LwsOpenScopeLink(&allowed, shared, version, NULL), HITLS_SUCCESS);
    ASSERT_EQ(LwsOpenScopeLink(&strict, shared, version, NULL), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(first->client, first->server, true, TRY_RECV_SERVER_HELLO), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(second->client, second->server, true, TRY_RECV_SERVER_HELLO), HITLS_SUCCESS);
    first->result = FRAME_CreateConnection(first->client, first->server, true, HS_STATE_BUTT);
    second->result = FRAME_CreateConnection(second->client, second->server, true, HS_STATE_BUTT);
    ASSERT_EQ(allowed.result, HITLS_SUCCESS);
    ASSERT_NE(strict.result, HITLS_SUCCESS);
    ASSERT_EQ(allowed.trace.firstError, HITLS_X509_ERR_VFY_SELF_ISSUED_CERT_IN_CHAIN);
    ASSERT_EQ(allowed.trace.clearResult, HITLS_PKI_SUCCESS);
    ASSERT_EQ(strict.trace.firstError, HITLS_X509_ERR_VFY_SELF_ISSUED_CERT_IN_CHAIN);
    ASSERT_EQ(LwsCheckFrameData(allowed.client, allowed.server, version, &allowed.trace), HITLS_SUCCESS);

    ASSERT_EQ(LwsOpenScopeLink(&retry, shared, version, NULL), HITLS_SUCCESS);
    ASSERT_NE(FRAME_CreateConnection(retry.client, retry.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(retry.trace.firstError, HITLS_X509_ERR_VFY_SELF_ISSUED_CERT_IN_CHAIN);

    trust = LwsNewConfig(version);
    ASSERT_TRUE(trust != NULL);
    ASSERT_EQ(HITLS_CFG_LoadVerifyFile(trust, LWS_SELF), HITLS_SUCCESS);
    ASSERT_EQ(LwsOpenScopeLink(&trusted, shared, version, trust), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(trusted.client, trusted.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(trusted.trace.firstError, HITLS_PKI_SUCCESS);
    ASSERT_EQ(LwsCheckFrameData(trusted.client, trusted.server, version, &trusted.trace), HITLS_SUCCESS);

EXIT:
    LwsFreeScopeLink(&allowed);
    LwsFreeScopeLink(&strict);
    LwsFreeScopeLink(&retry);
    LwsFreeScopeLink(&trusted);
    HITLS_CFG_FreeConfig(shared);
    HITLS_CFG_FreeConfig(trust);
}
/* END_CASE */

/* @
 * @test  SDV_TLS_LWS_VERIFY_CHAIN_TC003
 * @title TLS verification reports the expected chain or identity error.
 * @precon Dedicated valid and malformed certificate chains are available.
 * @brief Run the strict input, then change only the failed condition and retry.
 * @expect The negative run reports expectedError and its corrected run succeeds.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_VERIFY_CHAIN_TC003(int version, int scenario, int expectedError)
{
    static const LwsVerifyCase cases[] = {
        [1] = {&g_lwsValid, NULL},
        [2] = {&g_lwsSelf, &g_lwsTrustedSelf},
        [3] = {&g_lwsDirect, &g_lwsTrustedDirect},
        [4] = {&g_lwsNoRoot, &g_lwsValid},
        [5] = {&g_lwsLocalIssuer, &g_lwsLocalChain},
        [6] = {&g_lwsWrongHost, &g_lwsValid},
        [7] = {&g_lwsFuture, &g_lwsValid},
        [8] = {&g_lwsExpired, &g_lwsValid},
        [9] = {&g_lwsBadIssuer, &g_lwsValid},
    };
    LwsVerifyTrace first = {.id = 1};
    LwsVerifyTrace fixed = {.id = 2};

    HitlsInit();
    ASSERT_TRUE(scenario > 0 && (size_t)scenario < sizeof(cases) / sizeof(cases[0]));
    const LwsVerifyCase *test = &cases[scenario];
    int32_t ret = LwsRunConnection(version, test->input, &first);
    ASSERT_EQ(first.firstError, expectedError);
    if (test->control == NULL) {
        ASSERT_EQ(ret, HITLS_SUCCESS);
        goto EXIT;
    }
    ASSERT_NE(ret, HITLS_SUCCESS);
    ASSERT_EQ(first.storeError, expectedError);
    ASSERT_EQ(LwsRunConnection(version, test->control, &fixed), HITLS_SUCCESS);
    ASSERT_EQ(fixed.firstError, HITLS_PKI_SUCCESS);

EXIT:
    return;
}
/* END_CASE */

/* @
 * @test  SDV_TLS_LWS_VERIFY_POLICY_TC004
 * @title A verification exception does not suppress unrelated failures.
 * @precon Trust, time, and hostname failures have dedicated fixtures.
 * @brief Allow one selected verification error and retain all other checks.
 * @expect Only the selected single-error input or accepting application decision succeeds.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_VERIFY_POLICY_TC004(int version, int scenario)
{
    LwsVerifyTrace first = {.id = 1, .allowError = HITLS_X509_ERR_VFY_SELF_SIGNED_CERT_IN_CHAIN};
    LwsVerifyTrace second = {.id = 2};
    LwsVerifyInput input;
    const LwsVerifyInput *control = NULL;
    int32_t expected = HITLS_X509_ERR_VFY_HOSTNAME_FAIL;

    HitlsInit();
    switch (scenario) {
        case 1:
            ASSERT_EQ(LwsRunConnection(version, &g_lwsDirect, &first), HITLS_SUCCESS);
            ASSERT_EQ(first.firstError, first.allowError);
            ASSERT_NE(LwsRunConnection(version, &g_lwsDirect, &second), HITLS_SUCCESS);
            goto EXIT;
        case 2:
            control = &g_lwsDirect;
            input = *control;
            input.host = "b.test";
            break;
        case 3:
            control = &g_lwsNoRoot;
            input = *control;
            input.cert = LWS_EXPIRED_SERVER;
            first.allowError = HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY;
            expected = HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED;
            break;
        case 4:
            control = &g_lwsExpired;
            input = *control;
            input.host = "b.test";
            first.allowError = HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED;
            break;
        case 5: {
            LwsAppVerifyState reject = {0};
            LwsAppVerifyState accept = {0};
            ASSERT_NE(LwsRunAppVerify(version, 0, &reject), HITLS_SUCCESS);
            ASSERT_EQ(reject.calls, 1);
            ASSERT_EQ(LwsRunAppVerify(version, HITLS_APP_VERIFY_CALLBACK_SUCCESS, &accept), HITLS_SUCCESS);
            ASSERT_EQ(accept.calls, 1);
            goto EXIT;
        }
        default:
            ASSERT_TRUE(false);
    }
    second.allowError = first.allowError;
    ASSERT_NE(LwsRunConnection(version, &input, &first), HITLS_SUCCESS);
    ASSERT_EQ(first.lastError, expected);
    ASSERT_EQ(LwsRunConnection(version, control, &second), HITLS_SUCCESS);

EXIT:
    return;
}
/* END_CASE */

static int32_t LwsLoadTrustBuffer(HITLS_Config *cfg, const char *path)
{
    uint8_t *pem = NULL;
    uint32_t size = 0;
    int32_t ret = BSL_SAL_ReadFile(path, &pem, &size);
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_CFG_LoadVerifyBuffer(cfg, pem, size, TLS_PARSE_FORMAT_PEM);
    }
    BSL_SAL_Free(pem);
    return ret;
}

/* @
 * @test  SDV_TLS_LWS_JIT_TRUST_TC005
 * @title A failed chain succeeds only after adding the matching root.
 * @precon R1 and R2 use distinct names and keys.
 * @brief Fail without R1, retry with R2, then create a new connection with R1.
 * @expect The first two attempts fail and the R1 attempt succeeds.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_JIT_TRUST_TC005(int version, int scenario)
{
    LwsVerifyInput input = {NULL, LWS_CERT_DIR "jit_server.pem", LWS_CERT_DIR "jit_inter.pem", LWS_SERVER_KEY, "a.test",
                            NULL};
    HITLS_Config *cfg = NULL;
    int32_t expected = HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY;
    LwsVerifyTrace initial = {.id = 1};
    LwsVerifyTrace wrong = {.id = 2};
    LwsVerifyTrace right = {.id = 3};

    HitlsInit();
    cfg = LwsNewConfig(version);
    ASSERT_TRUE(cfg != NULL);
    if (scenario == 2) {
        ASSERT_EQ(LwsLoadTrustBuffer(cfg, input.chain), HITLS_SUCCESS);
        input.chain = NULL;
        expected = HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND;
    } else {
        ASSERT_EQ(scenario, 1);
    }
    ASSERT_NE(LwsRunWithConfig(cfg, version, &input, &initial), HITLS_SUCCESS);
    ASSERT_EQ(initial.firstError, expected);
    ASSERT_TRUE(initial.chainCount >= 2);
    ASSERT_TRUE(initial.skiCount >= 1);
    ASSERT_TRUE(initial.akiCount >= 1);
    ASSERT_TRUE(initial.leafMissingSki);
    ASSERT_TRUE(initial.authorityIssuer);
    static const uint8_t interKid[] = {0x69, 0x37, 0xef, 0x15, 0x18, 0x56, 0x26, 0x9a, 0x28, 0xc5,
                                       0x5c, 0xa3, 0xf1, 0x8c, 0x4a, 0xd6, 0xc3, 0xf9, 0x1,  0x1e};
    static const uint8_t rootKid[] = {0xb4, 0xc1, 0x19, 0xd0, 0xd8, 0xeb, 0xb6, 0x67, 0x79, 0x6e,
                                      0x82, 0xb6, 0xe2, 0xa1, 0x7b, 0xfb, 0xe3, 0xe9, 0xee, 0x4d};
    ASSERT_COMPARE("issuer KID", initial.copiedAki, initial.copiedAkiLen, interKid, sizeof(interKid));
    ASSERT_COMPARE("root KID", initial.lastAki, initial.lastAkiLen, rootKid, sizeof(rootKid));
    ASSERT_EQ(LwsLoadTrustBuffer(cfg, LWS_CERT_DIR "root2.pem"), HITLS_SUCCESS);
    ASSERT_NE(LwsRunWithConfig(cfg, version, &input, &wrong), HITLS_SUCCESS);
    ASSERT_EQ(LwsLoadTrustBuffer(cfg, LWS_ROOT), HITLS_SUCCESS);
    ASSERT_EQ(LwsRunWithConfig(cfg, version, &input, &right), HITLS_SUCCESS);
    ASSERT_EQ(right.firstError, HITLS_PKI_SUCCESS);
    ASSERT_EQ(right.delivered, 1);
    LwsVerifyTrace other = {.id = 4};
    const LwsVerifyInput otherServer = {
        NULL, LWS_CERT_DIR "server2.pem", LWS_CERT_DIR "inter2.pem", LWS_CERT_DIR "server2.key.pem", "b.test", NULL};
    ASSERT_NE(LwsRunConnection(version, &otherServer, &other), HITLS_SUCCESS);
    ASSERT_EQ(other.firstError, HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY);
    ASSERT_EQ(other.lastAkiLen, sizeof(rootKid));
    ASSERT_TRUE(memcmp(rootKid, other.lastAki, sizeof(rootKid)) != 0);

EXIT:
    HITLS_CFG_FreeConfig(cfg);
}
/* END_CASE */

typedef struct {
    int fd;
    BSL_UIO *uio;
    HITLS_Ctx *tls;
} LwsSocketEnd;

typedef struct {
    LwsSocketEnd client;
    LwsSocketEnd server;
} LwsSocketPair;

#define LWS_EMPTY_PAIR {.client = {.fd = -1}, .server = {.fd = -1}}

static int64_t LwsNowMs(void)
{
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
#endif
}

static void LwsFreeEnd(LwsSocketEnd *end)
{
    if (end->fd >= 0) {
        BSL_SAL_SockClose(end->fd);
        end->fd = -1;
    }
    if (end->uio != NULL) {
        BSL_UIO_SetFD(end->uio, -1);
    }
    HITLS_Free(end->tls);
    end->tls = NULL;
    BSL_UIO_Free(end->uio);
    end->uio = NULL;
}

static void LwsFreePair(LwsSocketPair *pair)
{
    LwsFreeEnd(&pair->client);
    LwsFreeEnd(&pair->server);
}

static int LwsListen(void)
{
    int fd = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (fd >= 0 && (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 4) != 0)) {
        BSL_SAL_SockClose(fd);
        return -1;
    }
    return fd;
}

static int32_t LwsAttach(LwsSocketEnd *end)
{
    int one = 1;
    ASSERT_EQ(BSL_SAL_SetSockopt(end->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)), BSL_SUCCESS);
    ASSERT_EQ(SetBlockMode(end->fd, false), 0);
    end->uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    ASSERT_TRUE(end->uio != NULL);
    BSL_UIO_SetFD(end->uio, end->fd);
    return HITLS_SetUio(end->tls, end->uio);

EXIT:
    return -1;
}

static int LwsConnectLoopback(int fd, const struct sockaddr_in *addr)
{
    ASSERT_EQ(addr->sin_family, AF_INET);
    ASSERT_EQ(addr->sin_addr.s_addr, htonl(INADDR_LOOPBACK));
    return connect(fd, (const struct sockaddr *)addr, sizeof(*addr));

EXIT:
    return -1;
}

static int32_t LwsNewPair(LwsSocketPair *pair, int listener, HITLS_Config *clientConfig, HITLS_Config *serverConfig)
{
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    ASSERT_EQ(getsockname(listener, (struct sockaddr *)&addr, &len), 0);
    pair->client.fd = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_STREAM, 0);
    ASSERT_TRUE(pair->client.fd >= 0);
    ASSERT_EQ(LwsConnectLoopback(pair->client.fd, &addr), 0);
    pair->server.fd = HltSocketId(accept(listener, NULL, NULL));
    ASSERT_TRUE(pair->server.fd >= 0);
    pair->server.tls = HITLS_New(serverConfig);
    pair->client.tls = HITLS_New(clientConfig);
    ASSERT_TRUE(pair->server.tls != NULL);
    ASSERT_TRUE(pair->client.tls != NULL);
    return HITLS_SUCCESS;

EXIT:
    return -1;
}

static int32_t LwsAttachClient(LwsSocketEnd *client, const char *host, HITLS_Session *session, HITLS_VerifyCb verify)
{
    if (session != NULL) {
        ASSERT_EQ(HITLS_SetSession(client->tls, session), HITLS_SUCCESS);
        ASSERT_TRUE(HITLS_GetSession(client->tls) != NULL);
    }
    ASSERT_EQ(HITLS_SetHost(client->tls, (char *)host), HITLS_SUCCESS);
    if (verify != NULL) {
        ASSERT_EQ(HITLS_SetVerifyCb(client->tls, verify), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_SetModeSupport(client->tls, HITLS_MODE_ACCEPT_MOVING_WRITE_BUFFER), HITLS_SUCCESS);
    }
    ASSERT_EQ(HITLS_SetServerName(client->tls, (uint8_t *)host, strlen(host)), HITLS_SUCCESS);
    return LwsAttach(client);

EXIT:
    return -1;
}

static int32_t LwsOpenPair(LwsSocketPair *pair, int listener, HITLS_Config *clientConfig, HITLS_Config *serverConfig,
                           HITLS_Session *session)
{
    ASSERT_EQ(LwsNewPair(pair, listener, clientConfig, serverConfig), HITLS_SUCCESS);
    ASSERT_EQ(LwsAttach(&pair->server), HITLS_SUCCESS);
    return LwsAttachClient(&pair->client, "a.test", session, NULL);

EXIT:
    return -1;
}

static int32_t LwsAddCert(HITLS_Config *cfg, const char *path, bool trust)
{
    HITLS_X509_Cert *cert = NULL;
    int32_t ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, path, &cert);
    if (ret == HITLS_PKI_SUCCESS) {
        ret = trust ? HITLS_CFG_AddCertToStore(cfg, cert, TLS_CERT_STORE_TYPE_DEFAULT, true) :
                      HITLS_CFG_AddChainCert(cfg, cert, true);
    }
    HITLS_X509_CertFree(cert);
    return ret;
}

static int32_t LwsIdentity(HITLS_Config *cfg, const char *leaf, const char *key, const char *issuer)
{
    ASSERT_EQ(HITLS_CFG_LoadCertFile(cfg, leaf, TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadKeyFile(cfg, key, TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_CheckPrivateKey(cfg), HITLS_SUCCESS);
    return LwsAddCert(cfg, issuer, false);

EXIT:
    return -1;
}

static HITLS_Config *LwsConfigTrust(int version, bool server, const char *root)
{
    HITLS_Config *cfg = HITLS_CFG_NewTLSConfig();
    int64_t when = LWS_VERIFY_TIME;
    if (cfg == NULL || HITLS_CFG_SetVersion(cfg, version, version) != HITLS_SUCCESS ||
        HITLS_CFG_SetVerifyNoneSupport(cfg, false) != HITLS_SUCCESS || LwsAddCert(cfg, root, true) != HITLS_SUCCESS ||
        HITLS_X509_StoreCtxCtrl(HITLS_CFG_GetCertStore(cfg), HITLS_X509_STORECTX_SET_TIME, &when, sizeof(when)) !=
            HITLS_PKI_SUCCESS ||
        (server && LwsIdentity(cfg, LWS_SERVER, LWS_SERVER_KEY, LWS_INTER) != HITLS_SUCCESS)) {
        HITLS_CFG_FreeConfig(cfg);
        return NULL;
    }
    return cfg;
}

static HITLS_Config *LwsConfig(int version, bool server)
{
    return LwsConfigTrust(version, server, LWS_ROOT);
}

static bool LwsWant(int32_t err)
{
    return err == HITLS_WANT_READ || err == HITLS_WANT_WRITE || err == HITLS_WANT_ACCEPT || err == HITLS_WANT_CONNECT;
}

static int32_t LwsHandshake(LwsSocketPair *pair, int version)
{
    int64_t until = LwsNowMs() + LWS_IO_TIMEOUT_MS;
    bool clientDone = false;
    bool serverDone = false;
    while (LwsNowMs() < until) {
        if (!clientDone) {
            int32_t ret = HITLS_Connect(pair->client.tls);
            clientDone = ret == HITLS_SUCCESS;
            if (!clientDone && !LwsWant(HITLS_GetError(pair->client.tls, ret))) {
                return ret;
            }
        }
        if (!serverDone) {
            int32_t ret = HITLS_Accept(pair->server.tls);
            serverDone = ret == HITLS_SUCCESS;
            if (!serverDone && !LwsWant(HITLS_GetError(pair->server.tls, ret))) {
                return ret;
            }
        }
        if (clientDone && serverDone) {
            uint16_t clientVersion = 0;
            uint16_t serverVersion = 0;
            ASSERT_EQ(HITLS_GetNegotiatedVersion(pair->client.tls, &clientVersion), HITLS_SUCCESS);
            ASSERT_EQ(clientVersion, version);
            ASSERT_EQ(HITLS_GetNegotiatedVersion(pair->server.tls, &serverVersion), HITLS_SUCCESS);
            ASSERT_EQ(serverVersion, version);
            return HITLS_SUCCESS;
        }
        if (pair->client.fd >= 0) {
            struct pollfd wait[] = {{pair->client.fd, POLLIN, 0}, {pair->server.fd, POLLIN, 0}};
            LwsPoll(wait, 2, 1);
        }
    }

EXIT:
    return -1;
}

static int32_t LwsTransfer(HITLS_Ctx *from, HITLS_Ctx *to, const void *data, uint32_t len)
{
    int64_t until = LwsNowMs() + LWS_IO_TIMEOUT_MS;
    uint8_t buf[LWS_BLOCK_SIZE];
    uint32_t sent = 0;
    uint32_t got = 0;
    while (got < len && LwsNowMs() < until) {
        uint32_t n = 0;
        if (sent < len) {
            int32_t ret = HITLS_Write(from, (const uint8_t *)data + sent, len - sent, &n);
            if (ret != HITLS_SUCCESS) {
                ASSERT_TRUE(LwsWant(HITLS_GetError(from, ret)));
            } else {
                sent += n;
            }
        }
        int32_t ret = HITLS_Read(to, buf, sizeof(buf), &n);
        if (ret != HITLS_SUCCESS) {
            ASSERT_TRUE(LwsWant(HITLS_GetError(to, ret)));
        } else {
            ASSERT_TRUE(n <= len - got);
            ASSERT_COMPARE("received data", buf, n, (const uint8_t *)data + got, n);
            got += n;
        }
    }
    return sent == len && got == len ? HITLS_SUCCESS : -1;

EXIT:
    return -1;
}

static int32_t LwsEcho(LwsSocketPair *pair, const char *id)
{
    ASSERT_EQ(LwsTransfer(pair->client.tls, pair->server.tls, id, strlen(id)), HITLS_SUCCESS);
    return LwsTransfer(pair->server.tls, pair->client.tls, id, strlen(id));

EXIT:
    return -1;
}

static int32_t LwsPeerEquals(HITLS_Ctx *ctx, const char *path)
{
    HITLS_X509_Cert *peer = HITLS_GetPeerCertificate(ctx);
    HITLS_X509_Cert *expected = NULL;
    int32_t ret = -1;
    if (peer != NULL && HITLS_X509_CertParseFile(BSL_FORMAT_PEM, path, &expected) == HITLS_PKI_SUCCESS) {
        ret = HITLS_X509_CertCmp(peer, expected);
    }
    HITLS_X509_CertFree(expected);
    HITLS_X509_CertFree(peer);
    return ret;
}

static const uint8_t g_lwsH1[] = "\010http/1.1";
static const uint8_t g_lwsH2H1[] = "\002h2\010http/1.1";

static int32_t LwsSelectAlpn(HITLS_Ctx *ctx, uint8_t **selected, uint8_t *len, uint8_t *client, uint32_t clientLen,
                             void *arg)
{
    (void)ctx;
    (void)arg;
    int32_t ret =
        HITLS_SelectAlpnProtocol(selected, len, (uint8_t *)g_lwsH2H1, sizeof(g_lwsH2H1) - 1, client, clientLen);
    return ret == HITLS_SUCCESS ? HITLS_ALPN_ERR_OK : HITLS_ALPN_ERR_NOACK;
}

static int32_t LwsNegotiatedAlpn(HITLS_Ctx *ctx, const char *expected)
{
    uint8_t *name = NULL;
    uint32_t len = UINT32_MAX;
    ASSERT_EQ(HITLS_GetSelectedAlpnProto(ctx, &name, &len), HITLS_SUCCESS);
    ASSERT_EQ(len, strlen(expected));
    return len == 0 || (name != NULL && memcmp(name, expected, len) == 0) ? HITLS_SUCCESS : -1;

EXIT:
    return -1;
}

typedef struct {
    HITLS_Session *ticket;
    int callbacks;
    int replaced;
    bool keep;
} LwsCache;

static int32_t LwsStoreSession(LwsCache *cache, HITLS_Session *s)
{
    if (cache == NULL) {
        return 0;
    }
    cache->callbacks++;
    if (!cache->keep) {
        return 0;
    }
    if (cache->ticket != NULL) {
        HITLS_SESS_Free(cache->ticket);
        cache->replaced++;
    }
    cache->ticket = s;
    return 1;
}

static int32_t LwsNewSession(HITLS_Ctx *ctx, HITLS_Session *s)
{
    return LwsStoreSession(HITLS_GetUserData(ctx), s);
}

static int32_t LwsEnableClientCache(HITLS_Config *cfg, HITLS_NewSessionCb cb)
{
    uint32_t mode = 0;
    ASSERT_EQ(HITLS_CFG_GetSessionCacheMode(cfg, &mode), HITLS_SUCCESS);
    mode |= HITLS_SESS_CACHE_CLIENT | HITLS_SESS_DISABLE_INTERNAL_STORE | HITLS_SESS_DISABLE_INTERNAL_LOOKUP;
    ASSERT_EQ(HITLS_CFG_SetSessionCacheMode(cfg, mode), HITLS_SUCCESS);
    return HITLS_CFG_SetNewSessionCb(cfg, cb);

EXIT:
    return -1;
}

typedef struct {
    const char *name;
    HITLS_Config *config;
    bool verify;
    uint8_t clientCaId[8];
} LwsSite;

typedef struct {
    HITLS_Config *owner;
    char tag[64];
    LwsCache entry;
} LwsClientCache;

typedef struct {
    LwsClientCache *cache;
    char tag[64];
    LwsSite *selected;
    HITLS_Config *verifiedBy;
    int32_t verifyError;
    bool clientVerifiedServer;
    bool noName;
    bool checkedReuse;
    bool reused;
    int rejectedAlert;
} LwsSiteTrace;

typedef struct {
    int listener;
    int version;
    LwsSite a;
    LwsSite b;
    LwsClientCache client;
    LwsSiteTrace trace;
} LwsSites;

static int32_t LwsSiteNewSession(HITLS_Ctx *ctx, HITLS_Session *session)
{
    LwsSiteTrace *trace = HITLS_GetUserData(ctx);
    if (trace == NULL || trace->cache == NULL || LwsStoreSession(&trace->cache->entry, session) == 0) {
        return 0;
    }
    memcpy(trace->cache->tag, trace->tag, sizeof(trace->tag));
    return 1;
}

static int32_t LwsLookupSession(LwsSites *sites, HITLS_Config *client, const char *host, HITLS_Session **session)
{
    if (client != sites->client.owner) {
        return HITLS_SUCCESS;
    }
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    ASSERT_EQ(getsockname(sites->listener, (struct sockaddr *)&addr, &len), 0);
    LwsSiteTrace *trace = &sites->trace;
    trace->cache = &sites->client;
    /* One client vhost, strict certificate checks and TCP use the plain LWS tag. */
    int n = snprintf(trace->tag, sizeof(trace->tag), "c1_%s_%u", host, (unsigned int)ntohs(addr.sin_port));
    ASSERT_TRUE(n > 0);
    ASSERT_TRUE((size_t)n < sizeof(trace->tag));
    if (strcmp(trace->cache->tag, trace->tag) == 0) {
        *session = trace->cache->entry.ticket;
    }
    return HITLS_SUCCESS;

EXIT:
    return -1;
}

static int32_t LwsSiteVerify(int32_t err, HITLS_CERT_StoreCtx *store)
{
    HITLS_Ctx *ctx = NULL;
    bool server = false;
    if (HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_USR_DATA, &ctx, sizeof(ctx)) != HITLS_PKI_SUCCESS ||
        ctx == NULL || HITLS_IsServer(ctx, &server) != HITLS_SUCCESS) {
        return HITLS_X509_ERR_INVALID_PARAM;
    }
    LwsSiteTrace *trace = HITLS_GetUserData(ctx);
    if (trace == NULL) {
        return HITLS_X509_ERR_INVALID_PARAM;
    }
    if (!server) {
        trace->clientVerifiedServer = true;
        return err;
    }
    trace->verifiedBy = HITLS_GetGlobalConfig(ctx);
    if (err != HITLS_PKI_SUCCESS && HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_ERROR, &trace->verifyError,
                                                            sizeof(trace->verifyError)) != HITLS_PKI_SUCCESS) {
        return err;
    }
    return trace->verifyError;
}

static LwsSite *LwsFindSite(LwsSites *sites, const char *name)
{
    if (strcmp(name, sites->a.name) == 0) {
        return &sites->a;
    }
    return strcmp(name, sites->b.name) == 0 ? &sites->b : NULL;
}

static int32_t LwsRouteSite(HITLS_Ctx *ctx, int *alert, void *arg)
{
    LwsSites *sites = arg;
    if (ctx == NULL) {
        return HITLS_ACCEPT_SNI_ERR_NOACK;
    }
    HITLS_Config *config = HITLS_GetGlobalConfig(ctx);
    LwsSite *listener = config == sites->a.config ? &sites->a : &sites->b;
    if (config != listener->config) {
        return HITLS_ACCEPT_SNI_ERR_OK;
    }
    LwsSiteTrace *trace = &sites->trace;
    const char *name = HITLS_GetServerName(ctx, HITLS_SNI_HOSTNAME_TYPE);
    if (name == NULL) {
        trace->noName = true;
        trace->selected = listener;
        return HITLS_ACCEPT_SNI_ERR_OK;
    }
    LwsSite *target = LwsFindSite(sites, name);
    if (target == NULL) {
        trace->rejectedAlert = *alert = ALERT_UNRECOGNIZED_NAME;
        return HITLS_ACCEPT_SNI_ERR_ALERT_FATAL;
    }
    if (target != listener) {
        trace->checkedReuse = HITLS_IsSessionReused(ctx, &trace->reused) == HITLS_SUCCESS;
        if (!trace->checkedReuse ||
            (trace->reused && memcmp(listener->clientCaId, target->clientCaId, sizeof(target->clientCaId)) != 0)) {
            trace->rejectedAlert = *alert = ALERT_HANDSHAKE_FAILURE;
            return HITLS_ACCEPT_SNI_ERR_ALERT_FATAL;
        }
    }
    if (HITLS_SetNewConfig(ctx, target->config) == NULL ||
        HITLS_SetClientVerifySupport(ctx, target->verify) != HITLS_SUCCESS ||
        HITLS_SetNoClientCertSupport(ctx, false) != HITLS_SUCCESS ||
        (target->verify && HITLS_SetVerifyCb(ctx, LwsSiteVerify) != HITLS_SUCCESS)) {
        return HITLS_ACCEPT_SNI_ERR_ALERT_FATAL;
    }
    trace->selected = target;
    return HITLS_ACCEPT_SNI_ERR_OK;
}

static int32_t LwsConfigureSite(LwsSites *sites, LwsSite *site, const char *caPath)
{
    HITLS_Config *cfg = site->config;
    ASSERT_EQ(HITLS_CFG_SetConfigUserData(cfg, sites), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCipherServerPreference(cfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetModeSupport(cfg, HITLS_MODE_ACCEPT_MOVING_WRITE_BUFFER | HITLS_MODE_RELEASE_BUFFERS),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetServerNameCb(cfg, LwsRouteSite), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetServerNameArg(cfg, sites), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetAlpnProtosSelectCb(cfg, LwsSelectAlpn, NULL), HITLS_SUCCESS);
    if (!site->verify) {
        return HITLS_SUCCESS;
    }
    /* LWS hashes the CA path including its terminating NUL. */
    uint8_t digest[20];
    uint32_t len = sizeof(digest);
    ASSERT_EQ(CRYPT_EAL_Md(CRYPT_MD_SHA1, (const uint8_t *)caPath, strlen(caPath) + 1, digest, &len), CRYPT_SUCCESS);
    memcpy(site->clientCaId, digest, sizeof(site->clientCaId));
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(cfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetNoClientCertSupport(cfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionIdCtx(cfg, (const uint8_t *)&site, sizeof(site)), HITLS_SUCCESS);
    return HITLS_CFG_SetVerifyCb(cfg, LwsSiteVerify);

EXIT:
    return -1;
}

typedef enum { LWS_FULL, LWS_REUSE, LWS_UNKNOWN_NAME, LWS_NO_CERT, LWS_WRONG_CA, LWS_CROSS_SITE } LwsSiteResult;

static int32_t LwsCheckSiteRejection(LwsSites *sites, HITLS_Ctx *server, int32_t ret, LwsSiteResult expected)
{
    LwsSiteTrace *trace = &sites->trace;
    if (expected == LWS_UNKNOWN_NAME) {
        ASSERT_EQ(ret, HITLS_MSG_HANDLE_SNI_UNRECOGNIZED_NAME);
        ASSERT_EQ(trace->rejectedAlert, ALERT_UNRECOGNIZED_NAME);
        return HITLS_SUCCESS;
    }
    ASSERT_TRUE(trace->checkedReuse);
    if (expected == LWS_CROSS_SITE && sites->version == HITLS_VERSION_TLS13) {
        ASSERT_TRUE(trace->reused);
        ASSERT_EQ(ret, HITLS_MSG_HANDLE_SNI_UNRECOGNIZED_NAME);
        ASSERT_EQ(trace->rejectedAlert, ALERT_HANDSHAKE_FAILURE);
        ASSERT_TRUE(trace->verifiedBy == NULL);
        ASSERT_TRUE(HITLS_GetGlobalConfig(server) == sites->a.config);
        return HITLS_SUCCESS;
    }
    ASSERT_TRUE(!trace->reused);
    ASSERT_EQ(trace->rejectedAlert, 0);
    ASSERT_TRUE(trace->selected == &sites->b);
    ASSERT_TRUE(HITLS_GetGlobalConfig(server) == sites->b.config);
    ASSERT_TRUE(HITLS_GetVerifyCb(server) == LwsSiteVerify);
    ASSERT_TRUE(trace->clientVerifiedServer);
    if (expected == LWS_NO_CERT) {
        ASSERT_EQ(ret, HITLS_MSG_HANDLE_NO_PEER_CERTIFIACATE);
        ASSERT_TRUE(trace->verifiedBy == NULL);
        return HITLS_SUCCESS;
    }
    ASSERT_EQ(ret, HITLS_CERT_ERR_VERIFY_CERT_CHAIN);
    ASSERT_TRUE(trace->verifiedBy == sites->b.config);
    ASSERT_TRUE(trace->verifyError == HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY ||
                trace->verifyError == HITLS_X509_ERR_ISSUE_CERT_NOT_FOUND);
    return HITLS_SUCCESS;

EXIT:
    return -1;
}

static int32_t LwsAtSite(LwsSocketPair *pair, LwsSites *sites, HITLS_Config *client, const char *name,
                         LwsSiteResult expected, const char *clientCert)
{
    LwsSite *target = LwsFindSite(sites, name);
    LwsSiteTrace *trace = &sites->trace;
    *trace = (LwsSiteTrace){0};
    ASSERT_EQ(LwsNewPair(pair, sites->listener, client, sites->a.config), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetUserData(pair->server.tls, trace), HITLS_SUCCESS);
    ASSERT_EQ(LwsAttach(&pair->server), HITLS_SUCCESS);
    ASSERT_EQ(
        HITLS_SetModeSupport(pair->server.tls, HITLS_MODE_ACCEPT_MOVING_WRITE_BUFFER | HITLS_MODE_RELEASE_BUFFERS),
        HITLS_SUCCESS);
    HITLS_Session *session = NULL;
    ASSERT_EQ(LwsLookupSession(sites, client, name, &session), HITLS_SUCCESS);
    if (expected == LWS_CROSS_SITE) {
        /* Server policy test only. A normal LWS client has a cache miss on B. */
        ASSERT_TRUE(session == NULL);
        session = sites->client.entry.ticket;
    }
    ASSERT_TRUE((session != NULL) == (expected == LWS_REUSE || expected == LWS_CROSS_SITE));
    ASSERT_EQ(LwsAttachClient(&pair->client, name, session, LwsSiteVerify), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetAlpnProtos(pair->client.tls, g_lwsH1, sizeof(g_lwsH1) - 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetUserData(pair->client.tls, trace), HITLS_SUCCESS);
    int32_t ret = LwsHandshake(pair, sites->version);
    if (expected != LWS_FULL && expected != LWS_REUSE) {
        return LwsCheckSiteRejection(sites, pair->server.tls, ret, expected);
    }
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_TRUE(target != NULL);
    ASSERT_TRUE(trace->selected == target);
    ASSERT_TRUE(HITLS_GetGlobalConfig(pair->server.tls) == target->config);
    bool reused = expected == LWS_REUSE;
    bool observed = !reused;
    ASSERT_EQ(HITLS_IsSessionReused(pair->client.tls, &observed), HITLS_SUCCESS);
    ASSERT_EQ(observed, reused);
    ASSERT_EQ(HITLS_IsSessionReused(pair->server.tls, &observed), HITLS_SUCCESS);
    ASSERT_EQ(observed, reused);
    ASSERT_EQ(trace->rejectedAlert, 0);
    ASSERT_EQ(trace->clientVerifiedServer, !reused);
    ASSERT_TRUE(!trace->noName || (reused && sites->version == HITLS_VERSION_TLS12));
    const char *selected = HITLS_GetServerName(pair->server.tls, HITLS_SNI_HOSTNAME_TYPE);
    ASSERT_TRUE(selected != NULL);
    ASSERT_EQ(strcmp(selected, name), 0);
    ASSERT_TRUE(trace->verifiedBy == (target->verify && !reused ? target->config : NULL));
    if (!reused) {
        const char *serverCert = target == &sites->b ? LWS_CERT_DIR "server2.pem" : LWS_SERVER;
        ASSERT_EQ(LwsPeerEquals(pair->client.tls, serverCert), 0);
        if (clientCert != NULL) {
            ASSERT_EQ(LwsPeerEquals(pair->server.tls, clientCert), 0);
        }
    }
    ASSERT_EQ(LwsNegotiatedAlpn(pair->client.tls, "http/1.1"), HITLS_SUCCESS);
    return LwsEcho(pair, target->name);

EXIT:
    return -1;
}

static int32_t LwsEndSession(LwsSocketPair *pair)
{
    int64_t until = LwsNowMs() + LWS_SHUTDOWN_TIMEOUT_MS;
    uint32_t clientState = 0;
    uint32_t serverState = 0;
    const uint32_t closed = HITLS_SENT_SHUTDOWN | HITLS_RECEIVED_SHUTDOWN;
    do {
        int32_t clientRet = HITLS_Close(pair->client.tls);
        ASSERT_TRUE(clientRet == HITLS_SUCCESS || LwsWant(HITLS_GetError(pair->client.tls, clientRet)));
        int32_t serverRet = HITLS_Close(pair->server.tls);
        ASSERT_TRUE(serverRet == HITLS_SUCCESS || LwsWant(HITLS_GetError(pair->server.tls, serverRet)));
        ASSERT_EQ(HITLS_GetShutdownState(pair->client.tls, &clientState), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_GetShutdownState(pair->server.tls, &serverState), HITLS_SUCCESS);
    } while ((clientState != closed || serverState != closed) && LwsNowMs() < until);
    return clientState == closed && serverState == closed ? HITLS_SUCCESS : -1;

EXIT:
    return -1;
}

static int32_t LwsCacheAtA(LwsSocketPair *pair, LwsSites *sites, HITLS_Config *client, bool expectTicket)
{
    LwsCache *cache = &sites->client.entry;
    HITLS_SESS_Free(cache->ticket);
    cache->ticket = NULL;
    int before = cache->callbacks;
    ASSERT_EQ(LwsAtSite(pair, sites, client, "a.test", LWS_FULL, LWS_CERT_DIR "client.pem"), HITLS_SUCCESS);
    ASSERT_TRUE(cache->callbacks > before);
    ASSERT_TRUE(cache->ticket != NULL);
    ASSERT_TRUE(HITLS_SESS_IsResumable(cache->ticket));
    ASSERT_EQ(HITLS_SESS_HasTicket(cache->ticket), expectTicket);
    ASSERT_EQ(LwsEndSession(pair), HITLS_SUCCESS);
    LwsFreePair(pair);
    return HITLS_SUCCESS;

EXIT:
    return -1;
}

static void LwsSitesCase(int version, int scenario, bool resumption)
{
    FRAME_Init();
    HITLS_Config *a = LwsConfig(version, true);
    HITLS_Config *b = LwsConfigTrust(version, false, LWS_CERT_DIR "root2.pem");
    HITLS_Config *anon = LwsConfig(version, false);
    HITLS_Config *c1 = LwsConfig(version, false);
    HITLS_Config *c2 = LwsConfig(version, false);
    LwsSocketPair pair = LWS_EMPTY_PAIR;
    LwsSites sites = {
        .listener = LwsListen(),
        .version = version,
        .a = {.name = "a.test", .config = a, .verify = resumption},
        .b = {.name = "b.test", .config = b, .verify = true},
    };
    ASSERT_TRUE(sites.listener >= 0);
    ASSERT_TRUE(a != NULL);
    ASSERT_TRUE(b != NULL);
    ASSERT_TRUE(anon != NULL);
    ASSERT_TRUE(c1 != NULL);
    ASSERT_TRUE(c2 != NULL);
    ASSERT_EQ(LwsIdentity(b, LWS_CERT_DIR "server2.pem", LWS_CERT_DIR "server2.key.pem", LWS_CERT_DIR "inter2.pem"),
              HITLS_SUCCESS);
    ASSERT_EQ(LwsConfigureSite(&sites, &sites.a, LWS_ROOT), HITLS_SUCCESS);
    ASSERT_EQ(LwsConfigureSite(&sites, &sites.b, LWS_CERT_DIR "root2.pem"), HITLS_SUCCESS);
    ASSERT_EQ(LwsIdentity(c1, LWS_CERT_DIR "client.pem", LWS_CERT_DIR "client.key.pem", LWS_INTER), HITLS_SUCCESS);
    ASSERT_EQ(LwsIdentity(c2, LWS_CERT_DIR "client2.pem", LWS_CERT_DIR "client2.key.pem", LWS_CERT_DIR "inter2.pem"),
              HITLS_SUCCESS);
    ASSERT_EQ(LwsAddCert(anon, LWS_CERT_DIR "root2.pem", true), HITLS_SUCCESS);
    ASSERT_EQ(LwsAddCert(c1, LWS_CERT_DIR "root2.pem", true), HITLS_SUCCESS);
    ASSERT_EQ(LwsAddCert(c2, LWS_CERT_DIR "root2.pem", true), HITLS_SUCCESS);
    if (resumption && scenario != 3) {
        sites.client.owner = c1;
        sites.client.entry.keep = true;
        ASSERT_EQ(LwsEnableClientCache(c1, LwsSiteNewSession), HITLS_SUCCESS);
        if (scenario == 5) {
            ASSERT_EQ(version, HITLS_VERSION_TLS12);
            ASSERT_EQ(HITLS_CFG_SetSessionTicketSupport(a, false), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_CFG_SetSessionTicketSupport(c1, false), HITLS_SUCCESS);
        } else {
            /* Use the LWS client range. The listener pins the negotiated protocol. */
            ASSERT_EQ(HITLS_CFG_SetVersion(c1, HITLS_VERSION_TLS12, HITLS_VERSION_TLS13), HITLS_SUCCESS);
        }
        ASSERT_EQ(LwsCacheAtA(&pair, &sites, c1, scenario != 5), HITLS_SUCCESS);
        if (scenario == 4) {
            int callbacks = sites.client.entry.callbacks;
            ASSERT_EQ(LwsAtSite(&pair, &sites, c1, "b.test", LWS_WRONG_CA, NULL), HITLS_SUCCESS);
            ASSERT_EQ(sites.client.entry.callbacks, callbacks);
            LwsFreePair(&pair);
        }
        ASSERT_EQ(LwsAtSite(&pair, &sites, c1, "a.test", LWS_REUSE, NULL), HITLS_SUCCESS);
        if (scenario == 2) {
            ASSERT_EQ(LwsEndSession(&pair), HITLS_SUCCESS);
            LwsFreePair(&pair);
            ASSERT_EQ(LwsCacheAtA(&pair, &sites, c1, true), HITLS_SUCCESS);
            ASSERT_EQ(LwsAtSite(&pair, &sites, c1, "b.test", LWS_CROSS_SITE, NULL), HITLS_SUCCESS);
        }
    } else if (!resumption && scenario == 1) {
        ASSERT_EQ(LwsAtSite(&pair, &sites, anon, "a.test", LWS_FULL, NULL), HITLS_SUCCESS);
        LwsFreePair(&pair);
        ASSERT_EQ(LwsAtSite(&pair, &sites, anon, "b.test", LWS_NO_CERT, NULL), HITLS_SUCCESS);
        LwsFreePair(&pair);
        ASSERT_EQ(LwsAtSite(&pair, &sites, anon, "a.test", LWS_FULL, NULL), HITLS_SUCCESS);
    } else if (!resumption && scenario == 3) {
        ASSERT_EQ(LwsAtSite(&pair, &sites, anon, "unknown.test", LWS_UNKNOWN_NAME, NULL), HITLS_SUCCESS);
        LwsFreePair(&pair);
        ASSERT_EQ(LwsAtSite(&pair, &sites, anon, "a.test", LWS_FULL, NULL), HITLS_SUCCESS);
    } else {
        if (!resumption) {
            ASSERT_EQ(LwsAtSite(&pair, &sites, c1, "b.test", LWS_WRONG_CA, NULL), HITLS_SUCCESS);
            LwsFreePair(&pair);
        }
        ASSERT_EQ(LwsAtSite(&pair, &sites, c2, "b.test", LWS_FULL, LWS_CERT_DIR "client2.pem"), HITLS_SUCCESS);
    }

EXIT:
    LwsFreePair(&pair);
    HITLS_SESS_Free(sites.client.entry.ticket);
    if (sites.listener >= 0) {
        BSL_SAL_SockClose(sites.listener);
    }
    HITLS_CFG_FreeConfig(c2);
    HITLS_CFG_FreeConfig(c1);
    HITLS_CFG_FreeConfig(anon);
    HITLS_CFG_FreeConfig(b);
    HITLS_CFG_FreeConfig(a);
}

/* @
 * @test  SDV_TLS_LWS_SNI_MTLS_TC006
 * @title SNI selects the certificate and client authentication policy.
 * @precon Two SNI names with different client trust roots.
 * @brief Select the site certificate and its client authentication policy on one listener.
 * @expect A accepts anonymous requests, B requires C2, an unknown SNI is rejected.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_SNI_MTLS_TC006(int version, int scenario)
{
    LwsSitesCase(version, scenario, false);
}
/* END_CASE */

/* @
 * @test  SDV_TLS_LWS_SNI_RESUME_TC007
 * @title Session resumption respects the SNI and client trust root.
 * @precon Two sites requiring different client identities.
 * @brief Check LWS client cache isolation and the server's SNI resumption policy.
 * @expect Same-site resumption succeeds and B rejects A's identity.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_SNI_RESUME_TC007(int version, int scenario)
{
    LwsSitesCase(version, scenario, true);
}
/* END_CASE */

typedef struct {
    int listener;
    HITLS_Config *client;
    HITLS_Config *server;
} LwsLoopback;

static int32_t LwsInitLoopback(LwsLoopback *local, int version)
{
    FRAME_Init();
    local->listener = LwsListen();
    local->client = LwsConfig(version, false);
    local->server = LwsConfig(version, true);
    ASSERT_TRUE(local->listener >= 0);
    ASSERT_TRUE(local->client != NULL && local->server != NULL);
    return HITLS_SUCCESS;

EXIT:
    return HITLS_INTERNAL_EXCEPTION;
}

static void LwsFreeLoopback(LwsLoopback *local)
{
    if (local->listener >= 0) {
        BSL_SAL_SockClose(local->listener);
    }
    HITLS_CFG_FreeConfig(local->client);
    HITLS_CFG_FreeConfig(local->server);
}

static int32_t LwsResumeWithCache(LwsSocketPair *pair, const LwsLoopback *local, int version, HITLS_Session *ticket,
                                  bool expectReuse)
{
    ASSERT_EQ(LwsOpenPair(pair, local->listener, local->client, local->server, ticket), HITLS_SUCCESS);
    ASSERT_EQ(LwsHandshake(pair, version), HITLS_SUCCESS);
    bool reused = !expectReuse;
    ASSERT_EQ(HITLS_IsSessionReused(pair->client.tls, &reused), HITLS_SUCCESS);
    ASSERT_EQ(reused, expectReuse);
    return LwsEcho(pair, "cache-reconnect");

EXIT:
    return -1;
}

/* @
 * @test  SDV_TLS_LWS_SESSION_CACHE_TC008
 * @title The external session cache preserves valid tickets.
 * @precon One external client cache and a server whose ticket key can be rotated.
 * @brief Transfer new-session references, encode and decode them, and reconnect.
 * @expect Only a valid saved session and matching server key produce real resumption.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_SESSION_CACHE_TC008(int version, int scenario)
{
    LwsLoopback local;
    LwsSocketPair pair = LWS_EMPTY_PAIR;
    LwsCache cache = {.keep = scenario != 4};
    HITLS_Session *decoded = NULL;
    HITLS_Session *truncated = NULL;
    uint8_t *encoded = NULL;
    uint32_t len = 0;
    uint32_t used = 0;

    ASSERT_EQ(LwsInitLoopback(&local, version), HITLS_SUCCESS);
    ASSERT_EQ(LwsEnableClientCache(local.client, LwsNewSession), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSessionTicketSupport(local.server, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetTicketNums(local.server, scenario == 5 ? 2 : 1), HITLS_SUCCESS);
    ASSERT_EQ(LwsOpenPair(&pair, local.listener, local.client, local.server, NULL), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetUserData(pair.client.tls, &cache), HITLS_SUCCESS);
    ASSERT_EQ(LwsHandshake(&pair, version), HITLS_SUCCESS);
    ASSERT_EQ(LwsEcho(&pair, "obtain-ticket"), HITLS_SUCCESS);
    ASSERT_TRUE(cache.callbacks > 0);
    LwsFreePair(&pair);
    if (scenario == 4) {
        ASSERT_TRUE(cache.ticket == NULL);
        ASSERT_EQ(cache.replaced, 0);
        goto EXIT;
    }
    ASSERT_TRUE(cache.ticket != NULL);
    if (scenario == 5) {
        ASSERT_EQ(cache.callbacks, 2);
        ASSERT_EQ(cache.replaced, 1);
    }
    ASSERT_EQ(HITLS_SESS_Encode(cache.ticket, NULL, 0, &len), HITLS_SUCCESS);
    ASSERT_TRUE(len > 1);
    encoded = BSL_SAL_Malloc(len);
    ASSERT_TRUE(encoded != NULL);
    ASSERT_EQ(HITLS_SESS_Encode(cache.ticket, encoded, len, &used), HITLS_SUCCESS);
    ASSERT_EQ(used, len);
    HITLS_SESS_Free(cache.ticket);
    cache.ticket = NULL;
    if (scenario == 2) {
        ASSERT_NE(HITLS_SESS_Decode(&truncated, encoded, 1), HITLS_SUCCESS);
        ASSERT_TRUE(truncated == NULL);
        TestErrClear();
    }
    ASSERT_EQ(HITLS_SESS_Decode(&decoded, encoded, len), HITLS_SUCCESS);
    ASSERT_EQ(LwsResumeWithCache(&pair, &local, version, decoded, true), HITLS_SUCCESS);
    if (scenario == 3) {
        LwsFreePair(&pair);
        ASSERT_EQ(LwsOpenPair(&pair, local.listener, local.client, local.server, NULL), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_SetUserData(pair.client.tls, &cache), HITLS_SUCCESS);
        ASSERT_EQ(LwsHandshake(&pair, version), HITLS_SUCCESS);
        ASSERT_EQ(LwsEcho(&pair, "before-key-rotation"), HITLS_SUCCESS);
        ASSERT_TRUE(cache.ticket != NULL);
        LwsFreePair(&pair);
        uint8_t key[128];
        ASSERT_EQ(HITLS_CFG_GetSessionTicketKey(local.server, key, sizeof(key), &used), HITLS_SUCCESS);
        ASSERT_TRUE(used > 0);
        ASSERT_TRUE(used <= sizeof(key));
        key[0] ^= 1;
        ASSERT_EQ(HITLS_CFG_SetSessionTicketKey(local.server, key, used), HITLS_SUCCESS);
        ASSERT_EQ(LwsResumeWithCache(&pair, &local, version, cache.ticket, false), HITLS_SUCCESS);
    }

EXIT:
    LwsFreePair(&pair);
    HITLS_SESS_Free(truncated);
    HITLS_SESS_Free(decoded);
    HITLS_SESS_Free(cache.ticket);
    BSL_SAL_ClearFree(encoded, len);
    LwsFreeLoopback(&local);
}
/* END_CASE */

/* @
 * @test  SDV_TLS_LWS_ALPN_TC009
 * @title Both endpoints use the selected application protocol.
 * @precon Conflicting protocol preference order, H1 only, no overlap, or no extension.
 * @brief Negotiate ALPN and exchange the first bytes of the selected application protocol.
 * @expect Both peers agree on h2, http/1.1 or the empty selection.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_ALPN_TC009(int version, int scenario)
{
    LwsLoopback local;
    LwsSocketPair pair = LWS_EMPTY_PAIR;
    static const uint8_t both[] = "\010http/1.1\002h2", other[] = "\003foo";

    ASSERT_EQ(LwsInitLoopback(&local, version), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetAlpnProtosSelectCb(local.server, LwsSelectAlpn, NULL), HITLS_SUCCESS);
    for (int i = 0; i < (scenario == 4 ? 2 : 1); i++) {
        bool h2 = scenario == 1 || (scenario == 4 && i == 0);
        const char *expected = h2 ? "h2" : (scenario == 2 ? "http/1.1" : "");
        ASSERT_EQ(LwsOpenPair(&pair, local.listener, local.client, local.server, NULL), HITLS_SUCCESS);
        if (h2) {
            ASSERT_EQ(HITLS_SetAlpnProtos(pair.client.tls, both, sizeof(both) - 1), HITLS_SUCCESS);
        } else if (scenario == 2) {
            ASSERT_EQ(HITLS_SetAlpnProtos(pair.client.tls, g_lwsH1, sizeof(g_lwsH1) - 1), HITLS_SUCCESS);
        } else if (scenario == 3) {
            ASSERT_EQ(HITLS_SetAlpnProtos(pair.client.tls, other, sizeof(other) - 1), HITLS_SUCCESS);
        }
        ASSERT_EQ(LwsHandshake(&pair, version), HITLS_SUCCESS);
        ASSERT_EQ(LwsNegotiatedAlpn(pair.client.tls, expected), HITLS_SUCCESS);
        ASSERT_EQ(LwsNegotiatedAlpn(pair.server.tls, expected), HITLS_SUCCESS);
        if (h2) {
            static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            uint8_t settings[9] = {0, 0, 0, 4, 0, 0, 0, 0, 0};
            ASSERT_EQ(LwsTransfer(pair.client.tls, pair.server.tls, preface, sizeof(preface) - 1), HITLS_SUCCESS);
            ASSERT_EQ(LwsTransfer(pair.client.tls, pair.server.tls, settings, sizeof(settings)), HITLS_SUCCESS);
            ASSERT_EQ(LwsTransfer(pair.server.tls, pair.client.tls, settings, sizeof(settings)), HITLS_SUCCESS);
            settings[4] = 1;
            ASSERT_EQ(LwsTransfer(pair.server.tls, pair.client.tls, settings, sizeof(settings)), HITLS_SUCCESS);
            ASSERT_EQ(LwsTransfer(pair.client.tls, pair.server.tls, settings, sizeof(settings)), HITLS_SUCCESS);
        } else if (scenario == 2) {
            const char req[] = "GET /09-02 HTTP/1.1\r\nHost: a.test\r\n\r\n";
            const char rsp[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n09-02";
            ASSERT_EQ(LwsTransfer(pair.client.tls, pair.server.tls, req, sizeof(req) - 1), HITLS_SUCCESS);
            ASSERT_EQ(LwsTransfer(pair.server.tls, pair.client.tls, rsp, sizeof(rsp) - 1), HITLS_SUCCESS);
        }
        LwsFreePair(&pair);
    }

EXIT:
    LwsFreePair(&pair);
    LwsFreeLoopback(&local);
}
/* END_CASE */

static void LwsBlock(uint8_t *buf, uint32_t no)
{
    uint32_t net = htonl(no);
    memcpy(buf, &net, sizeof(net));
    for (uint32_t i = sizeof(net); i < LWS_BLOCK_SIZE; i++) {
        buf[i] = (uint8_t)(i + no);
    }
}

static int32_t LwsBackpressure(LwsSocketPair *pair)
{
    uint8_t block[LWS_BLOCK_SIZE];
    uint8_t moved[sizeof(block)];
    uint8_t received[sizeof(block)];
    uint8_t expected[sizeof(block)];
    int size = sizeof(block);
    uint32_t len = 0;
    uint32_t count = 0;
    ASSERT_EQ(BSL_SAL_SetSockopt(pair->client.fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)), BSL_SUCCESS);
    ASSERT_EQ(HITLS_SetModeSupport(pair->client.tls, HITLS_MODE_ACCEPT_MOVING_WRITE_BUFFER), HITLS_SUCCESS);
    for (; count < LWS_MAX_BLOCKS; count++) {
        LwsBlock(block, count);
        int32_t ret = HITLS_Write(pair->client.tls, block, sizeof(block), &len);
        if (ret != HITLS_SUCCESS) {
            ASSERT_EQ(HITLS_GetError(pair->client.tls, ret), HITLS_WANT_WRITE);
            break;
        }
        ASSERT_EQ(len, sizeof(block));
    }
    ASSERT_TRUE(count < LWS_MAX_BLOCKS);
    memcpy(moved, block, sizeof(moved));
    uint32_t pendingBlock = count;
    uint32_t readBlock = 0;
    uint32_t readOffset = 0;
    uint32_t goal = count + 1 < 16 ? 16 : count + 1;
    int64_t until = LwsNowMs() + LWS_WRITE_TIMEOUT_MS;
    while ((readBlock < goal || count < goal) && LwsNowMs() < until) {
        if (count < goal) {
            if (count != pendingBlock) {
                LwsBlock(moved, count);
            }
            int32_t ret = HITLS_Write(pair->client.tls, moved, sizeof(moved), &len);
            if (ret != HITLS_SUCCESS) {
                ASSERT_TRUE(LwsWant(HITLS_GetError(pair->client.tls, ret)));
            } else {
                ASSERT_EQ(len, sizeof(moved));
                count++;
            }
        }
        int32_t ret = HITLS_Read(pair->server.tls, received + readOffset, sizeof(received) - readOffset, &len);
        if (ret != HITLS_SUCCESS) {
            ASSERT_TRUE(LwsWant(HITLS_GetError(pair->server.tls, ret)));
        } else {
            readOffset += len;
            if (readOffset == sizeof(received)) {
                LwsBlock(expected, readBlock++);
                ASSERT_COMPARE("retried block", received, sizeof(received), expected, sizeof(expected));
                readOffset = 0;
            }
        }
    }
    ASSERT_EQ(readBlock, goal);
    ASSERT_EQ(count, goal);
    ASSERT_EQ(readOffset, 0);
    return LwsEcho(pair, "after-write-retry");

EXIT:
    return -1;
}

static int32_t LwsPending(LwsSocketPair *pair)
{
    uint8_t sent[LWS_BLOCK_SIZE];
    uint8_t got[sizeof(sent)];
    uint32_t n = 0;
    const uint32_t firstRead = 17;
    const uint32_t remaining = sizeof(sent) - firstRead;
    LwsBlock(sent, 37);
    ASSERT_EQ(HITLS_Write(pair->server.tls, sent, sizeof(sent), &n), HITLS_SUCCESS);
    ASSERT_EQ(n, sizeof(sent));
    struct pollfd pfd = {pair->client.fd, POLLIN, 0};
    ASSERT_EQ(LwsPoll(&pfd, 1, LWS_READ_TIMEOUT_MS), 1);
    int64_t until = LwsNowMs() + LWS_READ_TIMEOUT_MS;
    int32_t ret;
    do {
        ret = HITLS_Read(pair->client.tls, got, firstRead, &n);
        if (ret != HITLS_SUCCESS) {
            ASSERT_EQ(HITLS_GetError(pair->client.tls, ret), HITLS_WANT_READ);
        }
    } while (ret != HITLS_SUCCESS && LwsNowMs() < until);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(n, firstRead);
    ASSERT_EQ(HITLS_GetReadPendingBytes(pair->client.tls), remaining);
    ASSERT_EQ(HITLS_Read(pair->client.tls, got + firstRead, remaining, &n), HITLS_SUCCESS);
    ASSERT_EQ(n, remaining);
    ASSERT_EQ(HITLS_GetReadPendingBytes(pair->client.tls), 0);
    ASSERT_COMPARE("short read", got, sizeof(got), sent, sizeof(sent));
    return LwsEcho(pair, "after-short-read");

EXIT:
    return -1;
}

/* @
 * @test  SDV_TLS_LWS_WRITE_RETRY_TC010
 * @title Nonblocking retries and short reads preserve application data.
 * @precon One authenticated nonblocking TCP connection.
 * @brief Exercise an actual write retry or drain the buffered tail of a short read.
 * @expect Every byte is delivered in order and the connection remains usable.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_WRITE_RETRY_TC010(int version, int scenario)
{
    LwsLoopback local;
    LwsSocketPair pair = LWS_EMPTY_PAIR;

    ASSERT_EQ(LwsInitLoopback(&local, version), HITLS_SUCCESS);
    ASSERT_EQ(LwsOpenPair(&pair, local.listener, local.client, local.server, NULL), HITLS_SUCCESS);
    ASSERT_EQ(LwsHandshake(&pair, version), HITLS_SUCCESS);
    ASSERT_EQ(scenario == 1 ? LwsBackpressure(&pair) : LwsPending(&pair), HITLS_SUCCESS);

EXIT:
    LwsFreePair(&pair);
    LwsFreeLoopback(&local);
}
/* END_CASE */

static int32_t LwsShutdown(LwsSocketPair *pair, bool abrupt)
{
    uint32_t bits = 0;
    int32_t ret = HITLS_Close(pair->client.tls);
    ASSERT_TRUE(ret == HITLS_SUCCESS || LwsWant(HITLS_GetError(pair->client.tls, ret)));
    ASSERT_EQ(HITLS_GetShutdownState(pair->client.tls, &bits), HITLS_SUCCESS);
    ASSERT_EQ(bits, HITLS_SENT_SHUTDOWN);
    if (abrupt) {
        BSL_SAL_SockClose(pair->server.fd);
        pair->server.fd = -1;
    } else {
        ret = HITLS_Close(pair->server.tls);
        ASSERT_TRUE(ret == HITLS_SUCCESS || LwsWant(HITLS_GetError(pair->server.tls, ret)));
    }
    int64_t until = LwsNowMs() + LWS_SHUTDOWN_TIMEOUT_MS;
    do {
        ret = HITLS_Close(pair->client.tls);
        int32_t err = ret == HITLS_SUCCESS ? 0 : HITLS_GetError(pair->client.tls, ret);
        ASSERT_EQ(HITLS_GetShutdownState(pair->client.tls, &bits), HITLS_SUCCESS);
        if (abrupt && ret != HITLS_SUCCESS && !LwsWant(err)) {
            return (bits & HITLS_RECEIVED_SHUTDOWN) ? -1 : HITLS_SUCCESS;
        }
        if (!abrupt && bits == (HITLS_SENT_SHUTDOWN | HITLS_RECEIVED_SHUTDOWN)) {
            return HITLS_SUCCESS;
        }
    } while (LwsNowMs() < until);

EXIT:
    return -1;
}

/* @
 * @test  SDV_TLS_LWS_SHUTDOWN_TC011
 * @title TLS shutdown distinguishes close_notify from TCP EOF.
 * @precon Authenticated nonblocking TCP connection.
 * @brief Check peer notification, TCP EOF, and the socket bound to the TLS connection.
 * @expect Shutdown reflects the peer action, and the application socket remains open after TLS and UIO release.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_SHUTDOWN_TC011(int version, int scenario)
{
    LwsLoopback local;
    LwsSocketPair pair = LWS_EMPTY_PAIR;

    ASSERT_EQ(LwsInitLoopback(&local, version), HITLS_SUCCESS);
    ASSERT_EQ(LwsOpenPair(&pair, local.listener, local.client, local.server, NULL), HITLS_SUCCESS);
    ASSERT_EQ(LwsHandshake(&pair, version), HITLS_SUCCESS);
    ASSERT_EQ(LwsEcho(&pair, "before-close"), HITLS_SUCCESS);
    if (scenario == 3) {
        BSL_UIO *uio = HITLS_GetUio(pair.client.tls);
        int fd = -1;
        ASSERT_TRUE(uio != NULL);
        ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_GET_FD, sizeof(fd), &fd), BSL_SUCCESS);
        ASSERT_EQ(fd, pair.client.fd);
        HITLS_Free(pair.client.tls);
        pair.client.tls = NULL;
        BSL_UIO_Free(pair.client.uio);
        pair.client.uio = NULL;
        struct sockaddr_in peer;
        socklen_t len = sizeof(peer);
        ASSERT_EQ(getpeername(fd, (struct sockaddr *)&peer, &len), 0);
    } else {
        ASSERT_EQ(LwsShutdown(&pair, scenario == 2), HITLS_SUCCESS);
    }

EXIT:
    LwsFreePair(&pair);
    LwsFreeLoopback(&local);
}
/* END_CASE */

static int32_t LwsMemoryClient(HITLS_Config *cfg)
{
    BSL_Buffer cert = {0};
    BSL_Buffer key = {0};
    int32_t ret = BSL_SAL_ReadFile(LWS_CERT_DIR "client.pem", &cert.data, &cert.dataLen);
    if (ret == BSL_SUCCESS) {
        ret = BSL_SAL_ReadFile(LWS_CERT_DIR "client.key.pem", &key.data, &key.dataLen);
    }
    if (ret == BSL_SUCCESS) {
        ret = HITLS_CFG_LoadCertBuffer(cfg, cert.data, cert.dataLen, TLS_PARSE_FORMAT_PEM);
    }
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_CFG_LoadKeyBuffer(cfg, key.data, key.dataLen, TLS_PARSE_FORMAT_PEM);
    }
    BSL_SAL_FREE(cert.data);
    BSL_SAL_ClearFree(key.data, key.dataLen);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_CheckPrivateKey(cfg), HITLS_SUCCESS);
    return LwsAddCert(cfg, LWS_INTER, false);

EXIT:
    return -1;
}

static int32_t LwsMtls(HITLS_Config *cfg)
{
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(cfg, true), HITLS_SUCCESS);
    return HITLS_CFG_SetNoClientCertSupport(cfg, false);

EXIT:
    return -1;
}

/* @
 * @test  SDV_TLS_LWS_LOAD_IDENTITY_TC012
 * @title Client authentication uses the configured PEM identity.
 * @precon Client identities signed by different roots and a server initially trusting R1.
 * @brief Load the client identity, check the key and authenticate it independently at the server.
 * @expect PEM input lifetime, key mismatch and wrong trust anchor have distinct outcomes.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_LOAD_IDENTITY_TC012(int version, int scenario)
{
    LwsLoopback local;
    LwsSocketPair pair = LWS_EMPTY_PAIR;
    const char *leaf = scenario == 4 ? LWS_CERT_DIR "client2.pem" : LWS_CERT_DIR "client.pem";

    ASSERT_EQ(LwsInitLoopback(&local, version), HITLS_SUCCESS);
    ASSERT_EQ(LwsMtls(local.server), HITLS_SUCCESS);
    if (scenario == 2) {
        ASSERT_EQ(LwsMemoryClient(local.client), HITLS_SUCCESS);
    } else if (scenario == 4) {
        ASSERT_EQ(LwsIdentity(local.client, leaf, LWS_CERT_DIR "client2.key.pem", LWS_CERT_DIR "inter2.pem"),
                  HITLS_SUCCESS);
    } else {
        ASSERT_EQ(HITLS_CFG_LoadCertFile(local.client, leaf, TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
        if (scenario == 3) {
            int32_t ret = HITLS_CFG_LoadKeyFile(local.client, LWS_CERT_DIR "client2.key.pem", TLS_PARSE_FORMAT_PEM);
            ASSERT_TRUE(ret != HITLS_SUCCESS || HITLS_CFG_CheckPrivateKey(local.client) != HITLS_SUCCESS);
            TestErrClear();
        }
        ASSERT_EQ(HITLS_CFG_LoadKeyFile(local.client, LWS_CERT_DIR "client.key.pem", TLS_PARSE_FORMAT_PEM),
                  HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_CheckPrivateKey(local.client), HITLS_SUCCESS);
        ASSERT_EQ(LwsAddCert(local.client, LWS_INTER, false), HITLS_SUCCESS);
    }
    ASSERT_EQ(LwsOpenPair(&pair, local.listener, local.client, local.server, NULL), HITLS_SUCCESS);
    if (scenario == 4) {
        int32_t ret = LwsHandshake(&pair, version);
        ASSERT_NE(ret, HITLS_SUCCESS);
        ASSERT_NE(ret, -1);
        HITLS_ERROR verify = (HITLS_ERROR)HITLS_PKI_SUCCESS;
        ASSERT_EQ(HITLS_GetVerifyResult(pair.server.tls, &verify), HITLS_SUCCESS);
        ASSERT_NE(verify, HITLS_PKI_SUCCESS);
        LwsFreePair(&pair);
        TestErrClear();
        ASSERT_EQ(LwsAddCert(local.server, LWS_CERT_DIR "root2.pem", true), HITLS_SUCCESS);
        ASSERT_EQ(LwsOpenPair(&pair, local.listener, local.client, local.server, NULL), HITLS_SUCCESS);
    }
    ASSERT_EQ(LwsHandshake(&pair, version), HITLS_SUCCESS);
    ASSERT_EQ(LwsPeerEquals(pair.server.tls, leaf), 0);
    ASSERT_EQ(LwsEcho(&pair, "verified-client"), HITLS_SUCCESS);

EXIT:
    LwsFreePair(&pair);
    LwsFreeLoopback(&local);
}
/* END_CASE */

/* @
 * @test  SDV_TLS_LWS_ROTATE_IDENTITY_TC013
 * @title Server certificate rotation preserves established connections.
 * @precon Same name, different keys, mandatory client authentication and HTTP/1.1 ALPN.
 * @brief Keep the original connection alive while replacing the server identity.
 * @expect New handshakes use the last valid identity and live connections still exchange data.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_ROTATE_IDENTITY_TC013(int version, int scenario)
{
    FRAME_Init();
    int listener = LwsListen();
    LwsSocketPair a = LWS_EMPTY_PAIR;
    LwsSocketPair b = LWS_EMPTY_PAIR;
    LwsSocketPair c = LWS_EMPTY_PAIR;
    HITLS_Config *clientConfig = LwsConfig(version, false);
    HITLS_Config *anon = LwsConfig(version, false);
    HITLS_Config *old = LwsConfig(version, true);
    HITLS_Config *next = LwsConfig(version, false);
    HITLS_Config *bad = LwsConfig(version, false);
    ASSERT_EQ(scenario, 1);
    ASSERT_TRUE(listener >= 0);
    ASSERT_TRUE(clientConfig != NULL);
    ASSERT_TRUE(anon != NULL);
    ASSERT_TRUE(old != NULL);
    ASSERT_TRUE(next != NULL);
    ASSERT_TRUE(bad != NULL);
    ASSERT_EQ(LwsIdentity(clientConfig, LWS_CERT_DIR "client.pem", LWS_CERT_DIR "client.key.pem", LWS_INTER),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetAlpnProtos(clientConfig, g_lwsH1, sizeof(g_lwsH1) - 1), HITLS_SUCCESS);
    ASSERT_EQ(LwsMtls(old), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetAlpnProtosSelectCb(old, LwsSelectAlpn, NULL), HITLS_SUCCESS);
    ASSERT_EQ(LwsOpenPair(&a, listener, clientConfig, old, NULL), HITLS_SUCCESS);
    ASSERT_EQ(LwsHandshake(&a, version), HITLS_SUCCESS);
    ASSERT_EQ(LwsPeerEquals(a.client.tls, LWS_SERVER), 0);
    ASSERT_EQ(LwsNegotiatedAlpn(a.client.tls, "http/1.1"), HITLS_SUCCESS);
    ASSERT_EQ(LwsEcho(&a, "old-before-rotation"), HITLS_SUCCESS);
    ASSERT_EQ(LwsIdentity(next, LWS_CERT_DIR "server_new.pem", LWS_CERT_DIR "server_new.key.pem", LWS_INTER),
              HITLS_SUCCESS);
    ASSERT_EQ(LwsMtls(next), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetAlpnProtosSelectCb(next, LwsSelectAlpn, NULL), HITLS_SUCCESS);
    HITLS_CFG_FreeConfig(old);
    old = NULL;
    ASSERT_EQ(LwsEcho(&a, "old-after-rotation"), HITLS_SUCCESS);
    ASSERT_EQ(LwsOpenPair(&b, listener, clientConfig, next, NULL), HITLS_SUCCESS);
    ASSERT_EQ(LwsHandshake(&b, version), HITLS_SUCCESS);
    ASSERT_EQ(LwsNegotiatedAlpn(b.client.tls, "http/1.1"), HITLS_SUCCESS);
    ASSERT_EQ(LwsPeerEquals(b.client.tls, LWS_CERT_DIR "server_new.pem"), 0);
    ASSERT_EQ(LwsPeerEquals(b.server.tls, LWS_CERT_DIR "client.pem"), 0);
    ASSERT_EQ(LwsOpenPair(&c, listener, anon, next, NULL), HITLS_SUCCESS);
    int32_t ret = LwsHandshake(&c, version);
    ASSERT_NE(ret, HITLS_SUCCESS);
    ASSERT_NE(ret, -1);
    LwsFreePair(&c);
    TestErrClear();
    ASSERT_EQ(HITLS_CFG_LoadCertFile(bad, LWS_CERT_DIR "server_new.pem", TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
    ret = HITLS_CFG_LoadKeyFile(bad, LWS_SERVER_KEY, TLS_PARSE_FORMAT_PEM);
    ASSERT_TRUE(ret != HITLS_SUCCESS || HITLS_CFG_CheckPrivateKey(bad) != HITLS_SUCCESS);
    HITLS_CFG_FreeConfig(bad);
    bad = NULL;
    TestErrClear();
    ASSERT_EQ(LwsOpenPair(&c, listener, clientConfig, next, NULL), HITLS_SUCCESS);
    ASSERT_EQ(LwsHandshake(&c, version), HITLS_SUCCESS);
    ASSERT_EQ(LwsPeerEquals(c.client.tls, LWS_CERT_DIR "server_new.pem"), 0);
    ASSERT_EQ(LwsEcho(&a, "old-after-rejected-key"), HITLS_SUCCESS);
    ASSERT_EQ(LwsEcho(&b, "new-after-rejected-key"), HITLS_SUCCESS);
    ASSERT_EQ(LwsEcho(&c, "new-after-rollback"), HITLS_SUCCESS);

EXIT:
    LwsFreePair(&a);
    LwsFreePair(&c);
    LwsFreePair(&b);
    if (listener >= 0) {
        BSL_SAL_SockClose(listener);
    }
    HITLS_CFG_FreeConfig(bad);
    HITLS_CFG_FreeConfig(old);
    HITLS_CFG_FreeConfig(next);
    HITLS_CFG_FreeConfig(anon);
    HITLS_CFG_FreeConfig(clientConfig);
}
/* END_CASE */

typedef struct LwsDatagrams {
    struct LwsDatagrams *peer;
    struct sockaddr_in address;
    struct sockaddr_in peerAddress;
    int fd;
    uint16_t size[LWS_DGRAM_QUEUE_SIZE];
    uint8_t packets[LWS_DGRAM_QUEUE_SIZE][2048];
    uint32_t head;
    uint32_t queued;
} LwsDatagrams;

static bool LwsWouldBlock(void)
{
    int32_t err = BSL_SAL_SockGetLastSocketError();
    return err == EAGAIN || err == EWOULDBLOCK;
}

static int32_t LwsDgramWrite(BSL_UIO *uio, const void *buf, uint32_t len, uint32_t *n)
{
    LwsDatagrams *out = BSL_UIO_GetUserData(uio);
    *n = 0;
    if (out->fd >= 0) {
        ssize_t sent = send(out->fd, buf, len, 0);
        if (sent < 0 && LwsWouldBlock()) {
            return BSL_SUCCESS;
        }
        if (sent != (ssize_t)len) {
            return BSL_UIO_IO_EXCEPTION;
        }
    } else {
        LwsDatagrams *in = out->peer;
        if (in->queued == LWS_DGRAM_QUEUE_SIZE || len > sizeof(in->packets[0])) {
            return BSL_UIO_IO_EXCEPTION;
        }
        uint32_t index = (in->head + in->queued) % LWS_DGRAM_QUEUE_SIZE;
        memcpy(in->packets[index], buf, len);
        in->size[index] = len;
        in->queued++;
    }
    *n = len;
    return BSL_SUCCESS;
}

static int32_t LwsDgramRead(BSL_UIO *uio, void *buf, uint32_t cap, uint32_t *n)
{
    LwsDatagrams *in = BSL_UIO_GetUserData(uio);
    *n = 0;
    if (in->fd >= 0) {
        ssize_t got = recv(in->fd, buf, cap, LWS_RECV_FLAGS);
        if (got < 0 && LwsWouldBlock()) {
            return BSL_SUCCESS;
        }
        if (got < 0 || got > (ssize_t)cap) {
            return BSL_UIO_IO_EXCEPTION;
        }
        *n = got;
    } else if (in->queued != 0) {
        *n = in->size[in->head];
        if (*n > cap) {
            return BSL_UIO_IO_EXCEPTION;
        }
        memcpy(buf, in->packets[in->head], *n);
        in->head = (in->head + 1) % LWS_DGRAM_QUEUE_SIZE;
        in->queued--;
    }
    return BSL_SUCCESS;
}

static int32_t LwsDgramCtrl(BSL_UIO *uio, int32_t cmd, int32_t len, void *arg)
{
    LwsDatagrams *dg = BSL_UIO_GetUserData(uio);
    switch (cmd) {
        case BSL_UIO_FLUSH:
        case BSL_UIO_SET_ACCEPT:
        case BSL_UIO_SET_CONNECT_MODE:
            return BSL_SUCCESS;
        case BSL_UIO_UDP_SET_CONNECTED:
        case BSL_UIO_SET_PEER_IP_ADDR:
            if (arg == NULL || len != sizeof(dg->peerAddress)) {
                return BSL_INVALID_ARG;
            }
            memcpy(&dg->peerAddress, arg, len);
            return BSL_SUCCESS;
        case BSL_UIO_GET_PEER_IP_ADDR:
            if (arg == NULL || len < (int)sizeof(dg->peerAddress)) {
                return BSL_INVALID_ARG;
            }
            memcpy(arg, &dg->peerAddress, sizeof(dg->peerAddress));
            return BSL_SUCCESS;
        default:
            return BSL_UIO_FAIL;
    }
}

static int LwsDgramBind(LwsDatagrams *dg, bool network, uint16_t port)
{
    dg->address.sin_family = AF_INET;
    dg->address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (!network) {
        dg->address.sin_port = htons(port);
        return 0;
    }
    dg->fd = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_DGRAM, 0);
    ASSERT_TRUE(dg->fd >= 0);
    ASSERT_EQ(SetBlockMode(dg->fd, false), 0);
    socklen_t len = sizeof(dg->address);
    ASSERT_EQ(bind(dg->fd, (struct sockaddr *)&dg->address, len), 0);
    return getsockname(dg->fd, (struct sockaddr *)&dg->address, &len);

EXIT:
    return -1;
}

static int32_t LwsDgramEnd(LwsSocketEnd *end, LwsDatagrams *dg, HITLS_Config *cfg, BSL_UIO_Method *method)
{
    dg->peerAddress = dg->peer->address;
    end->fd = dg->fd;
    if (dg->fd >= 0) {
        ASSERT_EQ(LwsConnectLoopback(dg->fd, &dg->peerAddress), 0);
    }
    end->tls = HITLS_New(cfg);
    end->uio = BSL_UIO_New(method);
    ASSERT_TRUE(end->uio != NULL);
    ASSERT_TRUE(end->tls != NULL);
    BSL_UIO_SetInit(end->uio, true);
    BSL_UIO_SetUserData(end->uio, dg);
    ASSERT_EQ(BSL_UIO_Ctrl(end->uio, BSL_UIO_SET_PEER_IP_ADDR, sizeof(dg->peerAddress), &dg->peerAddress), BSL_SUCCESS);
    ASSERT_EQ(HITLS_SetUio(end->tls, end->uio), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetLinkMtu(end->tls, LWS_DGRAM_MTU), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMtu(end->tls, LWS_DGRAM_MTU), HITLS_SUCCESS);
    return HITLS_SUCCESS;

EXIT:
    return -1;
}

static int32_t LwsDgramIo(LwsSocketEnd *end, bool write, uint8_t *buf, uint32_t len, uint32_t *n)
{
    int64_t until = LwsNowMs() + LWS_IO_TIMEOUT_MS;
    int32_t ret;
    do {
        ret = write ? HITLS_Write(end->tls, buf, len, n) : HITLS_Read(end->tls, buf, len, n);
        if (ret == HITLS_SUCCESS || end->fd < 0) {
            return ret;
        }
        int32_t err = HITLS_GetError(end->tls, ret);
        if (err != HITLS_WANT_READ && err != HITLS_WANT_WRITE) {
            return ret;
        }
        struct pollfd wait = {end->fd, err == HITLS_WANT_READ ? POLLIN : POLLOUT, 0};
        LwsPoll(&wait, 1, 1);
    } while (LwsNowMs() < until);
    return ret;
}

/* @
 * @test  SDV_TLS_LWS_DGRAM_TC014
 * @title DTLS preserves datagram boundaries and exporter output.
 * @precon DTLS 1.2, custom UIO, delayed server, negotiated MTU of 1200.
 * @brief Preserve record boundaries and export context-dependent keying material over two data transports.
 * @expect Two differently sized datagrams arrive intact in both directions and both exporters agree.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_DGRAM_TC014(int transport)
{
    FRAME_Init();
    LwsDatagrams client = {.fd = -1};
    LwsDatagrams server = {.fd = -1};
    client.peer = &server;
    server.peer = &client;
    LwsSocketPair pair = LWS_EMPTY_PAIR;
    HITLS_Config *clientConfig = HITLS_CFG_NewDTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewDTLS12Config();
    BSL_UIO_Method *method = BSL_UIO_NewMethod();
    uint8_t keys[2][2][32] = {0};
    ASSERT_TRUE(clientConfig != NULL);
    ASSERT_TRUE(serverConfig != NULL);
    ASSERT_TRUE(method != NULL);
    ASSERT_EQ(LwsDgramBind(&client, transport == 2, 12001), 0);
    ASSERT_EQ(LwsDgramBind(&server, transport == 2, 12002), 0);
    ASSERT_EQ(LwsIdentity(serverConfig, LWS_SERVER, LWS_SERVER_KEY, LWS_INTER), HITLS_SUCCESS);
    ASSERT_EQ(LwsAddCert(clientConfig, LWS_ROOT, true), HITLS_SUCCESS);
    int64_t when = LWS_VERIFY_TIME;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(HITLS_CFG_GetCertStore(clientConfig), HITLS_X509_STORECTX_SET_TIME, &when,
                                      sizeof(when)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethodType(method, BSL_UIO_UDP), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(method, BSL_UIO_READ_CB, LwsDgramRead), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(method, BSL_UIO_WRITE_CB, LwsDgramWrite), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(method, BSL_UIO_CTRL_CB, LwsDgramCtrl), BSL_SUCCESS);
    ASSERT_EQ(LwsDgramEnd(&pair.client, &client, clientConfig, method), HITLS_SUCCESS);
    ASSERT_EQ(LwsDgramEnd(&pair.server, &server, serverConfig, method), HITLS_SUCCESS);
    int32_t ret = HITLS_Connect(pair.client.tls);
    ASSERT_NE(ret, HITLS_SUCCESS);
    ASSERT_TRUE(LwsWant(HITLS_GetError(pair.client.tls, ret)));
    ASSERT_EQ(LwsHandshake(&pair, HITLS_VERSION_DTLS12), HITLS_SUCCESS);
    uint8_t packets[2][317];
    uint8_t got[sizeof(packets[0])];
    const uint32_t sizes[] = {31, sizeof(packets[0])};
    uint32_t n = 0;
    for (int i = 0; i < 2; i++) {
        for (uint32_t j = 0; j < sizes[i]; j++) {
            packets[i][j] = i + 1 + j;
        }
        ASSERT_EQ(LwsDgramIo(&pair.client, true, packets[i], sizes[i], &n), HITLS_SUCCESS);
        ASSERT_EQ(n, sizes[i]);
    }
    for (int i = 0; i < 2; i++) {
        ASSERT_EQ(LwsDgramIo(&pair.server, false, got, sizeof(got), &n), HITLS_SUCCESS);
        ASSERT_COMPARE("server datagram", got, n, packets[i], sizes[i]);
        ASSERT_EQ(LwsDgramIo(&pair.server, true, got, n, &n), HITLS_SUCCESS);
        ASSERT_EQ(n, sizes[i]);
    }
    const char label[] = "EXPORTER-lws-sdv";
    for (int i = 0; i < 2; i++) {
        uint8_t context[] = {1, 2, (uint8_t)(3 - i)};
        ASSERT_EQ(LwsDgramIo(&pair.client, false, got, sizeof(got), &n), HITLS_SUCCESS);
        ASSERT_COMPARE("client datagram", got, n, packets[i], sizes[i]);
        ASSERT_EQ(HITLS_ExportKeyingMaterial(pair.client.tls, keys[i][0], sizeof(keys[i][0]), label, sizeof(label) - 1,
                                             context, sizeof(context), true),
                  HITLS_SUCCESS);
        ASSERT_EQ(HITLS_ExportKeyingMaterial(pair.server.tls, keys[i][1], sizeof(keys[i][1]), label, sizeof(label) - 1,
                                             context, sizeof(context), true),
                  HITLS_SUCCESS);
        ASSERT_COMPARE("exported key", keys[i][0], sizeof(keys[i][0]), keys[i][1], sizeof(keys[i][1]));
    }
    ASSERT_TRUE(memcmp(keys[0][0], keys[1][0], sizeof(keys[0][0])) != 0);

EXIT:
    BSL_SAL_CleanseData(keys, sizeof(keys));
    HITLS_Free(pair.client.tls);
    HITLS_Free(pair.server.tls);
    BSL_UIO_Free(pair.client.uio);
    BSL_UIO_Free(pair.server.uio);
    BSL_UIO_FreeMethod(method);
    if (client.fd >= 0) {
        BSL_SAL_SockClose(client.fd);
    }
    if (server.fd >= 0) {
        BSL_SAL_SockClose(server.fd);
    }
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
}
/* END_CASE */

/* @
 * @test  SDV_CRYPTO_LWS_PS256_TC015
 * @title PS256 verification accepts only the original signing input.
 * @precon Public/private RSA-2048 contexts, SHA-256, MGF1-SHA256, 32-byte salt.
 * @brief Verify a fixed PS256 signature and check a prehashed signature against the original message.
 * @expect Both signatures verify and a modified message is rejected.
 @ */
/* BEGIN_CASE */
void SDV_CRYPTO_LWS_PS256_TC015(int scenario, Hex *input, Hex *signature)
{
    TestMemInit();
    CRYPT_EAL_PkeyCtx *priv = NULL;
    CRYPT_EAL_PkeyCtx *pub = NULL;
    uint8_t digest[32];
    uint8_t generated[256];
    uint32_t n = sizeof(digest);
    uint32_t sigLen = sizeof(generated);
    CRYPT_MD_AlgId md = CRYPT_MD_SHA256;
    int32_t salt = sizeof(digest);
    BSL_Param params[] = {{CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &md, sizeof(md), 0},
                          {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &md, sizeof(md), 0},
                          {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &salt, sizeof(salt), 0},
                          BSL_PARAM_END};
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ASSERT_EQ(
        CRYPT_EAL_DecodeFileKey(BSL_FORMAT_PEM, CRYPT_PUBKEY_SUBKEY, LWS_CERT_DIR "ps256-public.pem", NULL, 0, &pub),
        CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(pub, CRYPT_CTRL_SET_RSA_EMSA_PSS, params, 0), CRYPT_SUCCESS);
    ASSERT_TRUE(input->len > 0);
    if (scenario == 2) {
        input->x[0] ^= 1;
        int32_t ret = CRYPT_EAL_Md(md, input->x, input->len, digest, &n);
        input->x[0] ^= 1;
        ASSERT_EQ(ret, CRYPT_SUCCESS);
        ASSERT_NE(CRYPT_EAL_PkeyVerifyData(pub, digest, n, signature->x, signature->len), CRYPT_SUCCESS);
        TestErrClear();
    }
    ASSERT_EQ(CRYPT_EAL_Md(md, input->x, input->len, digest, &n), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerifyData(pub, digest, n, signature->x, signature->len), CRYPT_SUCCESS);
    if (scenario == 1) {
        ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_PEM, CRYPT_PRIKEY_PKCS8_UNENCRYPT,
                                          "../testdata/tls/certificate/pem/rsa_sha256/server.key.pem", NULL, 0, &priv),
                  CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_EAL_PkeyCtrl(priv, CRYPT_CTRL_SET_RSA_EMSA_PSS, params, 0), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_EAL_PkeySignData(priv, digest, n, generated, &sigLen), CRYPT_SUCCESS);
        ASSERT_EQ(sigLen, signature->len);
        ASSERT_EQ(CRYPT_EAL_PkeyVerify(pub, CRYPT_MD_SHA256, input->x, input->len, generated, sigLen), CRYPT_SUCCESS);
    }

EXIT:
    CRYPT_EAL_PkeyFreeCtx(pub);
    CRYPT_EAL_PkeyFreeCtx(priv);
    TestRandDeInit();
}
/* END_CASE */

/* @
 * @test  SDV_CRYPTO_LWS_GCM_TC015
 * @title AES-GCM authenticates the JWE ciphertext and protected header.
 * @precon AES-256-GCM, raw protected-header AAD and a 128-bit authentication tag.
 * @brief Authenticate the RFC 7516 A.1 JWE vector before delivering the plaintext.
 * @expect Segmentation preserves the vector. Each one-field modification prevents delivery.
 @ */
/* BEGIN_CASE */
void SDV_CRYPTO_LWS_GCM_TC015(int scenario, Hex *key, Hex *iv, Hex *aad, Hex *pt, Hex *ct, Hex *tag)
{
    TestMemInit();
    CRYPT_EAL_CipherCtx *ctx = NULL;
    uint8_t buf[63];
    uint8_t input[sizeof(buf)];
    uint8_t header[128];
    uint8_t supplied[16];
    uint8_t observed[sizeof(supplied)];
    uint32_t tagLen = sizeof(supplied);
    ASSERT_EQ(pt->len, sizeof(buf));
    ASSERT_EQ(ct->len, sizeof(buf));
    ASSERT_EQ(tag->len, tagLen);
    ASSERT_TRUE(aad->len <= sizeof(header));
    for (int pass = 0; pass < (scenario == 1 ? 3 : 2); pass++) {
        bool encrypt = scenario == 1 && pass < 2;
        bool change = scenario > 1 && pass == 0;
        memcpy(input, encrypt ? pt->x : ct->x, sizeof(input));
        memcpy(header, aad->x, aad->len);
        memcpy(supplied, tag->x, tagLen);
        if (change) {
            uint8_t *field = scenario == 2 ? header : (scenario == 3 ? input : supplied);
            field[0] ^= 1;
        }
        ctx = CRYPT_EAL_CipherNewCtx(CRYPT_CIPHER_AES256_GCM);
        ASSERT_TRUE(ctx != NULL);
        ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key->x, key->len, iv->x, iv->len, encrypt), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAGLEN, &tagLen, sizeof(tagLen)), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_AAD, header, aad->len), CRYPT_SUCCESS);
        uint32_t offset = 0;
        while (offset < sizeof(buf)) {
            uint32_t part = sizeof(buf) - offset;
            if (encrypt && pass == 1 && offset < 16) {
                part = offset == 0 ? 1 : 15;
            }
            uint32_t consumed = sizeof(buf) - offset;
            ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, input + offset, part, buf + offset, &consumed), CRYPT_SUCCESS);
            ASSERT_EQ(consumed, part);
            offset += consumed;
        }
        ASSERT_EQ(CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_TAG, observed, tagLen), CRYPT_SUCCESS);
        bool authenticated = memcmp(observed, supplied, tagLen) == 0;
        ASSERT_EQ(authenticated, !change);
        if (authenticated) {
            ASSERT_COMPARE("JWE bytes", buf, sizeof(buf), encrypt ? ct->x : pt->x, sizeof(buf));
        }
        CRYPT_EAL_CipherFreeCtx(ctx);
        ctx = NULL;
    }

EXIT:
    CRYPT_EAL_CipherFreeCtx(ctx);
}
/* END_CASE */

static int32_t LwsCsrSetNames(HITLS_X509_Csr *csr)
{
    char dns[][7] = {"a.test", "b.test"};
    BslList *names = BSL_LIST_New(sizeof(HITLS_X509_GeneralName));
    HITLS_X509_Ext *ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    HITLS_X509_Attrs *attrs = NULL;
    int32_t ret = -1;
    if (names == NULL || ext == NULL) {
        goto EXIT;
    }
    for (int i = 0; i < 2; i++) {
        HITLS_X509_GeneralName *name = BSL_SAL_Calloc(1, sizeof(*name));
        if (name == NULL) {
            goto EXIT;
        }
        name->type = HITLS_X509_GN_DNS;
        name->value.data = (uint8_t *)dns[i];
        name->value.dataLen = strlen(dns[i]);
        if (BSL_LIST_AddElement(names, name, BSL_LIST_POS_END) != BSL_SUCCESS) {
            BSL_SAL_Free(name);
            goto EXIT;
        }
    }
    HITLS_X509_ExtSan san = {.names = names};
    if (HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_SET_SAN, &san, sizeof(san)) != HITLS_PKI_SUCCESS ||
        HITLS_X509_CsrCtrl(csr, HITLS_X509_CSR_GET_ATTRIBUTES, &attrs, sizeof(attrs)) != HITLS_PKI_SUCCESS) {
        goto EXIT;
    }
    ret = HITLS_X509_AttrCtrl(attrs, HITLS_X509_ATTR_SET_REQUESTED_EXTENSIONS, ext, 0);

EXIT:
    HITLS_X509_ExtFree(ext);
    BSL_LIST_FREE(names, NULL);
    return ret;
}

static void LwsCheckCsrNames(HITLS_X509_Csr *csr, bool withSan)
{
    BslList *subject = NULL;
    uint8_t *cn = NULL;
    uint32_t cnLen = 0;
    HITLS_X509_Attrs *attrs = NULL;
    HITLS_X509_Ext *ext = NULL;
    HITLS_X509_ExtSan san = {0};
    ASSERT_EQ(HITLS_X509_CsrCtrl(csr, HITLS_X509_GET_SUBJECT_DN, &subject, sizeof(subject)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(subject), 2); /* One RDN with one attribute. */
    ASSERT_EQ(HITLS_X509_GetNameByCid(subject, BSL_CID_AT_COMMONNAME, &cn, &cnLen), HITLS_PKI_SUCCESS);
    ASSERT_COMPARE("subject CN", cn, cnLen, "a.test", strlen("a.test"));

    ASSERT_EQ(HITLS_X509_CsrCtrl(csr, HITLS_X509_CSR_GET_ATTRIBUTES, &attrs, sizeof(attrs)), HITLS_PKI_SUCCESS);
    int32_t ret = HITLS_X509_AttrCtrl(attrs, HITLS_X509_ATTR_GET_REQUESTED_EXTENSIONS, &ext, sizeof(ext));
    if (!withSan) {
        ASSERT_EQ(ret, HITLS_X509_ERR_ATTR_NOT_FOUND);
        ASSERT_TRUE(ext == NULL);
        TestErrClear();
        goto EXIT;
    }
    ASSERT_EQ(ret, HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_ExtCtrl(ext, HITLS_X509_EXT_GET_SAN, &san, sizeof(san)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_COUNT(san.names), 2);
    bool foundA = false;
    bool foundB = false;
    for (HITLS_X509_GeneralName *name = BSL_LIST_GET_FIRST(san.names); name != NULL;
         name = BSL_LIST_GET_NEXT(san.names)) {
        ASSERT_EQ(name->type, HITLS_X509_GN_DNS);
        ASSERT_EQ(name->value.dataLen, strlen("a.test"));
        foundA |= memcmp(name->value.data, "a.test", name->value.dataLen) == 0;
        foundB |= memcmp(name->value.data, "b.test", name->value.dataLen) == 0;
    }
    ASSERT_TRUE(foundA);
    ASSERT_TRUE(foundB);

EXIT:
    HITLS_X509_ClearSubjectAltName(&san);
    HITLS_X509_ExtFree(ext);
    BSL_SAL_FREE(cn);
}

static void LwsCheckCsr(bool withSan)
{
    CRYPT_EAL_PkeyCtx *key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    CRYPT_EAL_PkeyCtx *pub = NULL;
    CRYPT_EAL_PkeyCtx *priv = NULL;
    HITLS_X509_Csr *req = HITLS_X509_CsrNew();
    HITLS_X509_Csr *parsed = NULL;
    BSL_Buffer der = {0};
    BSL_Buffer pem = {0};
    uint8_t e[] = {1, 0, 1};
    CRYPT_EAL_PkeyPara para = {.id = CRYPT_PKEY_RSA, .para.rsaPara = {.e = e, .eLen = sizeof(e), .bits = 2048}};
    HITLS_X509_DN cn = {BSL_CID_AT_COMMONNAME, (uint8_t *)"a.test", 6};
    ASSERT_TRUE(key != NULL);
    ASSERT_TRUE(req != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPara(key, &para), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(key), CRYPT_SUCCESS);
    ASSERT_EQ(HITLS_X509_CsrCtrl(req, HITLS_X509_SET_PUBKEY, key, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CsrCtrl(req, HITLS_X509_ADD_SUBJECT_NAME, &cn, 1), HITLS_PKI_SUCCESS);
    if (withSan) {
        ASSERT_EQ(LwsCsrSetNames(req), HITLS_PKI_SUCCESS);
    }
    ASSERT_EQ(HITLS_X509_CsrSign(CRYPT_MD_SHA256, key, NULL, req), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CsrGenBuff(BSL_FORMAT_ASN1, req, &der), HITLS_PKI_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(key, NULL, BSL_FORMAT_PEM, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &pem), CRYPT_SUCCESS);
    ASSERT_EQ(HITLS_X509_CsrParseBuff(BSL_FORMAT_ASN1, &der, &parsed), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CsrVerify(parsed), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CsrCtrl(parsed, HITLS_X509_GET_PUBKEY, &pub, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_PEM, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &pem, NULL, 0, &priv),
              CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pub, priv), CRYPT_SUCCESS);
    LwsCheckCsrNames(parsed, withSan);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(priv);
    CRYPT_EAL_PkeyFreeCtx(pub);
    HITLS_X509_CsrFree(parsed);
    BSL_SAL_ClearFree(pem.data, pem.dataLen);
    BSL_SAL_FREE(der.data);
    HITLS_X509_CsrFree(req);
    CRYPT_EAL_PkeyFreeCtx(key);
}

/* @
 * @test  SDV_PKI_LWS_CSR_TC016
 * @title The CSR preserves the requested subject and DNS names.
 * @precon Fresh 2048-bit RSA key per request, same CN for both requests in the second row.
 * @brief Release temporary SAN inputs before signing, then decode the exported key and CSR.
 * @expect Valid signatures and matching public keys. The second request inherits no extensions.
 @ */
/* BEGIN_CASE */
void SDV_PKI_LWS_CSR_TC016(int scenario)
{
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    LwsCheckCsr(true);
    if (scenario == 2) {
        LwsCheckCsr(false);
    }

EXIT:
    TestRandDeInit();
}
/* END_CASE */

/* @
 * @test  SDV_TLS_LWS_VERIFY_MATRIX_TC024
 * @title Verification policy changes only its designated certificate error.
 * @precon Each scenario changes one certificate or identity condition.
 * @brief Compare strict, policy, and corrected connections with identical TLS versions.
 * @expect Strict verification reports expectedError. The policy clears only the designated errors.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_VERIFY_MATRIX_TC024(int version, int scenario, int expectedError)
{
    static const LwsVerifyInput wrongIpv4 = {
        LWS_ROOT, LWS_CERT_DIR "server_ip4_wrong.pem", LWS_INTER, LWS_SERVER_KEY, "127.0.0.1", NULL};
    static const LwsVerifyInput ipv4 = {LWS_ROOT, LWS_CERT_DIR "server_ip4.pem", LWS_INTER, LWS_SERVER_KEY, "127.0.0.1",
                                        NULL};
    static const LwsVerifyInput wrongIpv6 = {
        LWS_ROOT, LWS_CERT_DIR "server_ip6_wrong.pem", LWS_INTER, LWS_SERVER_KEY, "::1", NULL};
    static const LwsVerifyInput ipv6 = {LWS_ROOT, LWS_CERT_DIR "server_ip6.pem", LWS_INTER, LWS_SERVER_KEY, "::1",
                                        NULL};
    static const LwsVerifyInput badSignature = {
        LWS_ROOT, LWS_CERT_DIR "server_bad_signature.pem", LWS_INTER, LWS_SERVER_KEY, "a.test", NULL};
    static const LwsVerifyInput pathLimit = {LWS_CERT_DIR "root_pathlen0.pem",
                                             LWS_CERT_DIR "server_pathlen0.pem",
                                             LWS_CERT_DIR "inter_pathlen0.pem",
                                             LWS_CERT_DIR "server_pathlen0.key.pem",
                                             "a.test",
                                             NULL};
    static const LwsVerifyInput clientOnly = {
        LWS_ROOT, LWS_CERT_DIR "server_client_only.pem", LWS_INTER, LWS_SERVER_KEY, "a.test", NULL};
    static const LwsVerifyInput critical = {
        LWS_ROOT, LWS_CERT_DIR "server_unknown_critical.pem", LWS_INTER, LWS_SERVER_KEY, "a.test", NULL};
    static const LwsVerifyInput noncritical = {
        LWS_ROOT, LWS_CERT_DIR "server_unknown_noncritical.pem", LWS_INTER, LWS_SERVER_KEY, "a.test", NULL};
    static const LwsVerifyInput revoked = {LWS_ROOT, LWS_CERT_DIR "server_crl.pem",       LWS_INTER, LWS_SERVER_KEY,
                                           "a.test", LWS_CERT_DIR "inter_revoked.crl.pem"};
    static const LwsVerifyInput clean = {LWS_ROOT, LWS_CERT_DIR "server_crl.pem",     LWS_INTER, LWS_SERVER_KEY,
                                         "a.test", LWS_CERT_DIR "inter_clean.crl.pem"};
    static const LwsVerifyInput untrustedBadIssuer = {NULL,           LWS_BAD_SERVER, LWS_BAD_INTER,
                                                      LWS_SERVER_KEY, "a.test",       NULL};
    static const LwsVerifyCase cases[] = {
        [1] = {&g_lwsSelf, &g_lwsTrustedSelf},
        [2] = {&g_lwsDirect, &g_lwsTrustedDirect},
        [3] = {&g_lwsNoRoot, &g_lwsValid},
        [4] = {&g_lwsLocalIssuer, &g_lwsLocalChain},
        [5] = {&g_lwsBadIssuer, &g_lwsValid},
        [6] = {&g_lwsFuture, &g_lwsValid},
        [7] = {&g_lwsExpired, &g_lwsValid},
        [8] = {&g_lwsWrongHost, &g_lwsValid},
        [9] = {&wrongIpv4, &ipv4},
        [10] = {&wrongIpv6, &ipv6},
        [11] = {&badSignature, &g_lwsValid},
        [12] = {&pathLimit, &g_lwsValid},
        [13] = {&clientOnly, &g_lwsValid},
        [14] = {&critical, &noncritical},
        [15] = {&revoked, &clean},
        [16] = {&untrustedBadIssuer, &g_lwsValid},
    };
    LwsVerifyTrace strict = {.id = 1};
    LwsVerifyTrace policy = {.id = 2};
    LwsVerifyTrace fixed = {.id = 3};

    HitlsInit();
    ASSERT_TRUE(scenario > 0 && (size_t)scenario < sizeof(cases) / sizeof(cases[0]));
    const LwsVerifyCase *test = &cases[scenario];
    if (scenario == 16) {
        policy.allowError = HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY;
        ASSERT_NE(LwsRunConnection(version, test->input, &policy), HITLS_SUCCESS);
        ASSERT_EQ(policy.firstError, policy.allowError);
        ASSERT_EQ(policy.lastError, expectedError);
    } else {
        ASSERT_NE(LwsRunConnection(version, test->input, &strict), HITLS_SUCCESS);
        ASSERT_EQ(strict.firstError, expectedError);
        if (scenario == 8) {
            LwsVerifyInput noHost = *test->input;
            noHost.host = NULL;
            ASSERT_EQ(LwsRunConnection(version, &noHost, &policy), HITLS_SUCCESS);
        } else if (scenario <= 7) {
            policy.allowError = expectedError;
            ASSERT_EQ(LwsRunConnection(version, test->input, &policy), HITLS_SUCCESS);
            ASSERT_EQ(policy.firstError, expectedError);
        } else {
            policy.allowError = HITLS_X509_ERR_VFY_SELF_SIGNED_CERT_IN_CHAIN;
            ASSERT_NE(LwsRunConnection(version, test->input, &policy), HITLS_SUCCESS);
            ASSERT_EQ(policy.firstError, expectedError);
        }
    }
    ASSERT_EQ(LwsRunConnection(version, test->control, &fixed), HITLS_SUCCESS);

EXIT:
    return;
}
/* END_CASE */

static int32_t LwsRunMtls(int version, const char *clientCert, LwsVerifyTrace *serverTrace)
{
    HITLS_Config *clientConfig = LwsNewConfig(version);
    HITLS_Config *serverConfig = LwsNewConfig(version);
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    LwsVerifyTrace clientTrace = {.id = 100};
    int32_t ret = HITLS_INTERNAL_EXCEPTION;

    if (clientConfig == NULL || serverConfig == NULL ||
        HITLS_CFG_SetClientVerifySupport(serverConfig, true) != HITLS_SUCCESS ||
        HITLS_CFG_SetNoClientCertSupport(serverConfig, false) != HITLS_SUCCESS ||
        HITLS_CFG_LoadVerifyFile(serverConfig, LWS_CERT_DIR "root2.pem") != HITLS_SUCCESS ||
        LwsIdentity(serverConfig, LWS_CERT_DIR "server2.pem", LWS_CERT_DIR "server2.key.pem",
                    LWS_CERT_DIR "inter2.pem") != HITLS_SUCCESS ||
        (clientCert != NULL && LwsIdentity(clientConfig, clientCert, LWS_CERT_DIR "client2.key.pem",
                                           LWS_CERT_DIR "inter2.pem") != HITLS_SUCCESS)) {
        goto EXIT;
    }
    client = LwsCreateClient(clientConfig, LWS_CERT_DIR "root2.pem");
    server = FRAME_CreateLinkBase(serverConfig, BSL_UIO_TCP, false);
    if (client == NULL || server == NULL || LwsConfigureClient(client, &clientTrace, "b.test") != HITLS_SUCCESS) {
        goto EXIT;
    }
    int64_t when = LWS_VERIFY_TIME;
    if (HITLS_SetServerName(client->ssl, (uint8_t *)"b.test", 6) ||
        HITLS_X509_StoreCtxCtrl(HITLS_GetCertStore(server->ssl), HITLS_X509_STORECTX_SET_TIME, &when, sizeof(when))) {
        goto EXIT;
    }
    serverTrace->ctx = server->ssl;
    if (HITLS_SetUserData(server->ssl, serverTrace) != HITLS_SUCCESS ||
        HITLS_SetVerifyCb(server->ssl, (HITLS_VerifyCb)LwsVerifyCb) != HITLS_SUCCESS) {
        goto EXIT;
    }
    ret = FRAME_CreateConnection(client, server, true, HS_STATE_BUTT);
    if (ret == HITLS_SUCCESS) {
        ret = LwsCheckFrameData(client, server, version, serverTrace);
    }

EXIT:
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
    return ret;
}

/* @
 * @test  SDV_TLS_LWS_MTLS_VERIFY_CB_TC025
 * @title Server-side client-certificate decisions remain connection scoped.
 * @precon The B identity and C2 client chain share R2.
 * @brief Exercise valid, rejected, expired, overridden, and absent client identities.
 * @expect Only accepted or explicitly overridden C2 identities complete mTLS.
 @ */
/* BEGIN_CASE */
void SDV_TLS_LWS_MTLS_VERIFY_CB_TC025(int version, int scenario)
{
    const char *valid = LWS_CERT_DIR "client2.pem";
    const char *expired = LWS_CERT_DIR "client2_expired.pem";
    LwsVerifyTrace first = {.id = 1};
    LwsVerifyTrace second = {.id = 2};

    HitlsInit();
    switch (scenario) {
        case 1:
            ASSERT_EQ(LwsRunMtls(version, valid, &first), HITLS_SUCCESS);
            ASSERT_TRUE(first.callbackCount > 0);
            ASSERT_EQ(first.firstError, HITLS_PKI_SUCCESS);
            break;
        case 2:
            first.successDecision = HITLS_X509_ERR_INVALID_PARAM;
            ASSERT_NE(LwsRunMtls(version, valid, &first), HITLS_SUCCESS);
            ASSERT_TRUE(first.callbackCount > 0);
            ASSERT_EQ(LwsRunMtls(version, valid, &second), HITLS_SUCCESS);
            break;
        case 3:
            ASSERT_NE(LwsRunMtls(version, expired, &first), HITLS_SUCCESS);
            ASSERT_EQ(first.firstError, HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED);
            break;
        case 4:
            first.allowError = HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED;
            ASSERT_EQ(LwsRunMtls(version, expired, &first), HITLS_SUCCESS);
            ASSERT_EQ(first.firstError, HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED);
            ASSERT_NE(LwsRunMtls(version, expired, &second), HITLS_SUCCESS);
            break;
        case 5:
            first.allowError = HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED;
            first.successDecision = HITLS_X509_ERR_INVALID_PARAM;
            ASSERT_NE(LwsRunMtls(version, expired, &first), HITLS_SUCCESS);
            ASSERT_EQ(first.firstError, HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED);
            break;
        case 6:
            ASSERT_NE(LwsRunMtls(version, NULL, &first), HITLS_SUCCESS);
            ASSERT_EQ(first.callbackCount, 0);
            ASSERT_EQ(LwsRunMtls(version, valid, &second), HITLS_SUCCESS);
            break;
        default:
            ASSERT_TRUE(false);
    }

EXIT:
    return;
}
/* END_CASE */

#ifdef HITLS_PKI_X509_VFY_CB
typedef struct {
    int calls;
    int failure;
    int storeFailure;
} LwsPkiTrace;

static int32_t LwsRecordVerifyError(int32_t error, HITLS_X509_StoreCtx *store)
{
    LwsPkiTrace *trace = NULL;
    int32_t current = -1;
    if (HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_USR_DATA, &trace, sizeof(trace)) != HITLS_PKI_SUCCESS ||
        trace == NULL ||
        HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_ERROR, &current, sizeof(current)) != HITLS_PKI_SUCCESS) {
        return HITLS_X509_ERR_INVALID_PARAM;
    }
    trace->calls++;
    if (error != HITLS_PKI_SUCCESS) {
        trace->failure = error;
        trace->storeFailure = current;
    }
    return error;
}

#define LWS_SIGN "../testdata/cert/chain/certVer/"

static int32_t LwsLoadAnchor(HITLS_X509_StoreCtx *store, const char *path)
{
    HITLS_X509_Cert *cert = NULL;
    int32_t ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, path, &cert);
    if (ret == HITLS_PKI_SUCCESS) {
        ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, cert, 0);
    }
    HITLS_X509_CertFree(cert);
    return ret;
}

static int32_t LwsAppendCert(BslList *chain, const char *path)
{
    HITLS_X509_Cert *cert = NULL;
    int32_t ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, path, &cert);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = BSL_LIST_AddElement(chain, cert, BSL_LIST_POS_END);
    if (ret != BSL_SUCCESS) {
        HITLS_X509_CertFree(cert);
    }
    return ret;
}

static void LwsCheckCertStage(int scenario, bool control, int expected)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    LwsPkiTrace trace = {0};
    const char *issuer = LWS_INTER;
    const char *anchor = LWS_ROOT;
    const char *end = LWS_SERVER;
    int64_t when = LWS_VERIFY_TIME;
    X509_STORECTX_VerifyCb cb = LwsRecordVerifyError;
    ASSERT_TRUE(store != NULL);
    ASSERT_TRUE(chain != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_USR_DATA, &trace, sizeof(void *)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB, cb, sizeof(cb)), HITLS_PKI_SUCCESS);
    switch (scenario) {
        case 1:
            ASSERT_EQ(LwsLoadAnchor(store, control ? anchor : end), expected);
            ASSERT_EQ(trace.calls, 0);
            goto EXIT;
        case 2:
            if (!control) {
                issuer = LWS_CERT_DIR "inter_no_certsign.pem";
            }
            break;
        case 3:
            if (!control) {
                anchor = LWS_CERT_DIR "root_pathlen0.pem";
                issuer = LWS_CERT_DIR "inter_pathlen0.pem";
                end = LWS_CERT_DIR "server_pathlen0.pem";
            }
            break;
        case 4: {
            int32_t depth = control ? 5 : 1;
            ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_DEPTH, &depth, sizeof(depth)),
                      HITLS_PKI_SUCCESS);
            break;
        }
        case 5: {
            uint32_t bits = control ? 112 : 128;
            anchor = LWS_CERT_DIR "a_rsa2048_sha256_root.pem";
            issuer = LWS_CERT_DIR "a_rsa3072_sha384_inter.pem";
            end = LWS_CERT_DIR "a_ecp256_sha256_leaf.pem";
            ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)),
                      HITLS_PKI_SUCCESS);
            break;
        }
#ifdef HITLS_PKI_X509_VFY_IDENTITY
        case 6:
        case 7: {
            bool uri = scenario == 6;
            /* These strings are compared with the local certificate's SAN. */
            char *id = uri ? (control ? "https://example.com" : "https://other.example") :
                             (control ? "_imaps.example.net" : "_xmpp.example.net");
            int cmd = uri ? HITLS_X509_STORECTX_SET_URI_ID : HITLS_X509_STORECTX_SET_SRV_ID;
            ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, cmd, id, 0), HITLS_PKI_SUCCESS);
            issuer = NULL;
            anchor = LWS_CERT_DIR "uri_srv_rootca.pem";
            end = LWS_CERT_DIR "uri_srv_server.pem";
            break;
        }
#endif
        case 13:
            end = control ? LWS_CERT_DIR "server_unknown_noncritical.pem" : LWS_CERT_DIR "server_unknown_critical.pem";
            break;
        case 14:
            when = 1790812800;
            anchor = LWS_SIGN "certVer_root.pem";
            issuer = LWS_SIGN "certVer_inter.pem";
            end = control ? LWS_SIGN "certVer_leaf.pem" : LWS_SIGN "certVer_leaf_tampered.pem";
            break;
        default:
            ASSERT_TRUE(false);
    }
    ASSERT_EQ(LwsLoadAnchor(store, anchor), HITLS_PKI_SUCCESS);
    ASSERT_EQ(LwsAppendCert(chain, end), HITLS_PKI_SUCCESS);
    if (issuer != NULL) {
        ASSERT_EQ(LwsAppendCert(chain, issuer), HITLS_PKI_SUCCESS);
    }
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &when, sizeof(when)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), expected);
    ASSERT_TRUE(trace.calls > 0);
    ASSERT_EQ(trace.failure, expected);
    ASSERT_EQ(trace.storeFailure, expected);

EXIT:
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}

#ifndef HITLS_PKI_X509_VFY_CRL_LITE
static void LwsCheckPairedCrl(int scenario, bool control, int expected)
{
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    BslList *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    HITLS_X509_Crl *crl = NULL;
    int64_t when = LWS_VERIFY_TIME;
    uint64_t flags = HITLS_X509_VFY_FLAG_CRL_DEV;
    LwsPkiTrace trace = {0};
    X509_STORECTX_VerifyCb cb = LwsRecordVerifyError;
    const char *path = LWS_CERT_DIR "crl_stage_clean.pem";
    if (!control && scenario == 9) {
        path = LWS_CERT_DIR "crl_stage_wrong_signature.pem";
    }
    if (!control && scenario == 10) {
        path = LWS_CERT_DIR "crl_stage_revoked.pem";
    }
    ASSERT_TRUE(store != NULL);
    ASSERT_TRUE(chain != NULL);
    ASSERT_EQ(LwsLoadAnchor(store, LWS_ROOT), HITLS_PKI_SUCCESS);
    ASSERT_EQ(LwsAppendCert(chain, LWS_SERVER), HITLS_PKI_SUCCESS);
    ASSERT_EQ(LwsAppendCert(chain, LWS_INTER), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_USR_DATA, &trace, sizeof(void *)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB, cb, sizeof(cb)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &when, sizeof(when)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flags, sizeof(flags)),
              HITLS_PKI_SUCCESS);
    if (control || scenario != 8) {
        ASSERT_EQ(HITLS_X509_CrlParseFile(BSL_FORMAT_PEM, path, &crl), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crl, 0), HITLS_PKI_SUCCESS);
    }
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), expected);
    ASSERT_EQ(trace.failure, expected);
    ASSERT_EQ(trace.storeFailure, expected);

EXIT:
    HITLS_X509_CrlFree(crl);
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}

static void LwsCheckCrlStage(int scenario, bool control, int expected)
{
    static const int fixture[] = {7, 6, 2, 20, 20};
    int id = fixture[scenario - 8];
    int64_t when = 1781481600;
    char certs[128], crls[128];
    if (scenario >= 11) {
        when = control ? 1778803200 : (scenario == 11 ? 1775001600 : 1781481600);
    }
    const char *dir = "../testdata/cert/test_for_crl/crl_verify/cases";
    snprintf(certs, sizeof(certs), "%s/case%d/certs.pem", dir, id);
    snprintf(crls, sizeof(crls), "%s/case%d/crls.pem", dir, id);
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    BslList *chain = NULL;
    BslList *crlList = NULL;
    X509_STORECTX_VerifyCb cb = LwsRecordVerifyError;
    LwsPkiTrace trace = {0};
    uint64_t flags = HITLS_X509_VFY_FLAG_CRL_ALL | HITLS_X509_VFY_FLAG_CRL_USE_DELTA;
    ASSERT_TRUE(store != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_USR_DATA, &trace, sizeof(void *)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB, cb, sizeof(cb)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flags, sizeof(flags)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBundleFile(BSL_FORMAT_PEM, certs, &chain), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CrlParseBundleFile(BSL_FORMAT_PEM, crls, &crlList), HITLS_PKI_SUCCESS);
    for (HITLS_X509_Crl *crl = BSL_LIST_GET_FIRST(crlList); crl != NULL; crl = BSL_LIST_GET_NEXT(crlList)) {
        ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crl, 0), HITLS_PKI_SUCCESS);
    }
    store->certChain = chain;
    ASSERT_EQ(HITLS_X509_VerifyCrl(store, chain, &when), expected);
    ASSERT_EQ(trace.failure, expected);
    ASSERT_EQ(trace.storeFailure, expected);

EXIT:
    if (store != NULL) {
        store->certChain = NULL;
    }
    BSL_LIST_FREE(crlList, (BSL_LIST_PFUNC_FREE)HITLS_X509_CrlFree);
    HITLS_X509_StoreCtxFree(store);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
}
#endif /* HITLS_PKI_X509_VFY_CRL_LITE */
#endif /* HITLS_PKI_X509_VFY_CB */

/* @
 * @test  SDV_X509_LWS_ERROR_STAGE_TC026
 * @title PKI reports the expected error at each verification stage.
 * @precon Signed test chain, identity or CRL fixture and a fresh validation context per attempt.
 * @brief Compare each PKI failure at its originating stage with a successful control.
 * @expect Exact stage and verification error are observed before the corrected input succeeds.
 @ */
/* BEGIN_CASE */
void SDV_X509_LWS_ERROR_STAGE_TC026(int scenario, int expectedError)
{
#ifdef HITLS_PKI_X509_VFY_CB
    TestMemInit();
    if (scenario >= 8 && scenario <= 12) {
#ifdef HITLS_PKI_X509_VFY_CRL_LITE
        SKIP_TEST();
#else
        LwsCheckCrlStage(scenario, false, expectedError);
        TestErrClear();
        if (scenario <= 10) {
            LwsCheckPairedCrl(scenario, false, expectedError);
            TestErrClear();
            LwsCheckPairedCrl(scenario, true, HITLS_PKI_SUCCESS);
        } else {
            LwsCheckCrlStage(scenario, true, HITLS_PKI_SUCCESS);
            LwsCheckPairedCrl(scenario, true, HITLS_PKI_SUCCESS);
        }
#endif
    } else {
#ifndef HITLS_PKI_X509_VFY_IDENTITY
        if (scenario == 6 || scenario == 7) {
            SKIP_TEST();
        }
#endif
        LwsCheckCertStage(scenario, false, expectedError);
        TestErrClear();
        LwsCheckCertStage(scenario, true, HITLS_PKI_SUCCESS);
    }
#else
    (void)scenario;
    (void)expectedError;
    SKIP_TEST();
#endif
}
/* END_CASE */
