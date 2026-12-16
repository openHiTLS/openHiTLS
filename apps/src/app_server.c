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

#include "app_server.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include "app_errno.h"
#include "app_print.h"
#include "app_opt.h"
#include "app_provider.h"
#include "app_sm.h"
#include "app_keymgmt.h"
#include "app_utils.h"
#include "app_tls_common.h"
#include "hitls.h"
#include "hitls_cert_init.h"
#include "hitls_crypt_init.h"
#include "hitls_debug.h"
#include "hitls_session.h"
#include "crypt_errno.h"
#include "bsl_uio.h"
#include "crypt_eal_init.h"
#include "crypt_eal_rand.h"
#include "bsl_sal.h"
#include "bsl_err.h"
#include "bsl_log.h"

#define DEFAULT_DTLCP_TIMEOUT 5

static volatile bool g_loopFlag = true;

static int ServerMainLoop(HITLS_Config *config, int listenFd, HITLS_ServerParams *params);

/* Thread server parameters structure */
typedef struct {
    HITLS_Config *config;
    int listenFd;
    HITLS_ServerParams *params;
    int ret;
} ThreadServerArgs;

static void *ThreadServerMainLoop(void *arg)
{
    ThreadServerArgs *threadArgs = (ThreadServerArgs *)arg;
    threadArgs->ret = ServerMainLoop(threadArgs->config, threadArgs->listenFd, threadArgs->params);
    g_loopFlag = false;
    return NULL;
}

#ifdef HITLS_APP_SM_MODE
static int32_t HeartBeatLoop(HITLS_Config *config, int listenFd, HITLS_ServerParams *params);

static void *ThreadHeartBeatLoop(void *arg)
{
    ThreadServerArgs *threadArgs = (ThreadServerArgs *)arg;
    threadArgs->ret = HeartBeatLoop(threadArgs->config, threadArgs->listenFd, threadArgs->params);
    return NULL;
}
#endif

/* Server option types */
typedef enum {
    HITLS_SERVER_OPT_ACCEPT = 2,
    HITLS_SERVER_OPT_PORT,

    /* Protocol options */
    HITLS_SERVER_OPT_TLS,
    HITLS_SERVER_OPT_TLS1_2,
    HITLS_SERVER_OPT_TLS1_3,
    HITLS_SERVER_OPT_TLCP,
    HITLS_SERVER_OPT_DTLCP,
    HITLS_SERVER_OPT_CIPHER,
    
    /* Certificate options */
    HITLS_SERVER_OPT_CAFILE,
    HITLS_SERVER_OPT_CHAINCAFILE,
    HITLS_SERVER_OPT_CERT,
    HITLS_SERVER_OPT_KEY,
    HITLS_SERVER_OPT_NO_VERIFY,
    
    /* TLCP options */
    HITLS_SERVER_OPT_TLCP_ENC_CERT,
    HITLS_SERVER_OPT_TLCP_ENC_KEY,
    HITLS_SERVER_OPT_TLCP_SIGN_CERT,
    HITLS_SERVER_OPT_TLCP_SIGN_KEY,
    
    /* Service options */
    HITLS_SERVER_OPT_ACCEPT_ONCE,
    
    /* Output options */
    HITLS_SERVER_OPT_QUIET,
    HITLS_SERVER_OPT_STATE,
    HITLS_SERVER_OPT_MSG,
    
    /* Format options */
    HITLS_SERVER_OPT_CERTFORM,
    HITLS_SERVER_OPT_KEYFORM,
    HITLS_APP_PROV_ENUM,

#ifdef HITLS_APP_SM_MODE
    /* SM mode options */
    HITLS_SM_OPTIONS_ENUM,
#endif
#ifdef HITLS_TLS_MTC
    HITLS_SERVER_OPT_MTC,
    HITLS_SERVER_OPT_MTC_CERT,
    HITLS_SERVER_OPT_MTC_X509_CERT,
    HITLS_SERVER_OPT_MTC_KEY,
    HITLS_SERVER_OPT_MTC_LANDMARK,
    HITLS_SERVER_OPT_MTC_ANCHOR_ID,
    HITLS_SERVER_OPT_MTC_LANDMARK_CERT,
    HITLS_SERVER_OPT_MTC_X509_KEY,
    HITLS_SERVER_OPT_MTC_LANDMARK_PATTERN,
#endif
    HITLS_SERVER_OPT_MAX,
} HITLS_ServerOptType;

/* Command line options for server */
static const HITLS_CmdOption g_serverOptions[] = {
    /* Listen options */
    {"accept",      HITLS_SERVER_OPT_ACCEPT,      HITLS_APP_OPT_VALUETYPE_STRING,      "Listen on host:port"},
    {"port",        HITLS_SERVER_OPT_PORT,        HITLS_APP_OPT_VALUETYPE_UINT,        "Listen port (default 4433)"},

    /* Protocol options */
    {"tls",         HITLS_SERVER_OPT_TLS,         HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Use TLS protocol (default)"},
    {"tls1_2",      HITLS_SERVER_OPT_TLS1_2,      HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Use TLS 1.2 only"},
    {"tls1_3",      HITLS_SERVER_OPT_TLS1_3,      HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Use TLS 1.3 only"},
    {"tlcp",        HITLS_SERVER_OPT_TLCP,        HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Use TLCP protocol"},
    {"dtlcp",       HITLS_SERVER_OPT_DTLCP,       HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Use DTLCP protocol"},
    {"cipher",      HITLS_SERVER_OPT_CIPHER,      HITLS_APP_OPT_VALUETYPE_STRING,      "Specify cipher suites"},
    
    /* Certificate options */
    {"CAfile",      HITLS_SERVER_OPT_CAFILE,      HITLS_APP_OPT_VALUETYPE_IN_FILE,     "CA certificate file"},
    {"chainCAfile", HITLS_SERVER_OPT_CHAINCAFILE, HITLS_APP_OPT_VALUETYPE_IN_FILE,     "CA file for certificate chain"},
    {"cert",        HITLS_SERVER_OPT_CERT,        HITLS_APP_OPT_VALUETYPE_IN_FILE,     "Server certificate for TLS"},
    {"key",         HITLS_SERVER_OPT_KEY,         HITLS_APP_OPT_VALUETYPE_IN_FILE,     "Server private key for TLS"},
    {"noverify",    HITLS_SERVER_OPT_NO_VERIFY,   HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Don't verify client certificate"},
    
    /* TLCP options */
    {"tlcp_enc_cert", HITLS_SERVER_OPT_TLCP_ENC_CERT, HITLS_APP_OPT_VALUETYPE_IN_FILE, "TLCP encryption certificate"},
    {"tlcp_enc_key",  HITLS_SERVER_OPT_TLCP_ENC_KEY,  HITLS_APP_OPT_VALUETYPE_IN_FILE, "TLCP encryption private key"},
    {"tlcp_sign_cert", HITLS_SERVER_OPT_TLCP_SIGN_CERT, HITLS_APP_OPT_VALUETYPE_IN_FILE, "TLCP signature certificate"},
    {"tlcp_sign_key",  HITLS_SERVER_OPT_TLCP_SIGN_KEY,  HITLS_APP_OPT_VALUETYPE_IN_FILE, "TLCP signature private key"},
    
    /* Service options */
    {"accept_once", HITLS_SERVER_OPT_ACCEPT_ONCE, HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Accept only one connection"},
    
    /* Output options */
    {"quiet",       HITLS_SERVER_OPT_QUIET,       HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Quiet mode"},
    {"state",       HITLS_SERVER_OPT_STATE,       HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Show handshake state"},
    {"msg",         HITLS_SERVER_OPT_MSG,         HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Show handshake messages"},
    
    /* Format options */
    {"certform",    HITLS_SERVER_OPT_CERTFORM,    HITLS_APP_OPT_VALUETYPE_FMT_PEMDER,  "Certificate format (PEM|DER)"},
    {"keyform",     HITLS_SERVER_OPT_KEYFORM,     HITLS_APP_OPT_VALUETYPE_FMT_PEMDER,  "Private key format (PEM|DER)"},
    
    {"help",        HITLS_APP_OPT_HELP,           HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Show help"},
    HITLS_APP_PROV_OPTIONS,
#ifdef HITLS_APP_SM_MODE
    /* SM mode options */
    HITLS_SM_OPTIONS,
#endif
#ifdef HITLS_TLS_MTC
    {"mtc",           HITLS_SERVER_OPT_MTC,           HITLS_APP_OPT_VALUETYPE_NO_VALUE, "Enable MTC mode"},
    {"mtc_cert",      HITLS_SERVER_OPT_MTC_CERT,      HITLS_APP_OPT_VALUETYPE_IN_FILE,  "MTC certificate file"},
    {"mtc_x509_cert", HITLS_SERVER_OPT_MTC_X509_CERT, HITLS_APP_OPT_VALUETYPE_IN_FILE,  "X.509 cert for cert manager"},
    {"mtc_key",       HITLS_SERVER_OPT_MTC_KEY,       HITLS_APP_OPT_VALUETYPE_IN_FILE,  "Private key file for MTC mode"},
    {"mtc_landmark",  HITLS_SERVER_OPT_MTC_LANDMARK,  HITLS_APP_OPT_VALUETYPE_NO_VALUE, "Mark MTC cert as landmark-relative (legacy single-cert)"},
    {"mtc_anchor_id", HITLS_SERVER_OPT_MTC_ANCHOR_ID, HITLS_APP_OPT_VALUETYPE_STRING,   "Trust anchor ID (hex OID binary, e.g. 82da4b300e)"},
    {"mtc_landmark_cert", HITLS_SERVER_OPT_MTC_LANDMARK_CERT, HITLS_APP_OPT_VALUETYPE_IN_FILE, "Landmark-relative MTC cert (three-way adaptive)"},
    {"mtc_x509_key",  HITLS_SERVER_OPT_MTC_X509_KEY,  HITLS_APP_OPT_VALUETYPE_IN_FILE,  "X.509 private key (defaults to mtc_key)"},
    {"mtc_landmark_pattern", HITLS_SERVER_OPT_MTC_LANDMARK_PATTERN, HITLS_APP_OPT_VALUETYPE_STRING, "Landmark TrustAnchorIDPattern (hex) for ClientHello-driven selection"},
#endif
    {NULL,          0,                            0,                                   NULL}
};

typedef int (*ServerOptHandleFunc)(HITLS_ServerParams *);
typedef struct {
    int optType;
    ServerOptHandleFunc func;
} ServerOptHandleFuncMap;

static void InitServerParams(HITLS_ServerParams *params, AppProvider *provider)
{
    if (params == NULL || provider == NULL) {
        return;
    }
    
    /* Set default values */
    params->port = 4433;
    params->backlog = 5;
    params->protocol = NULL;
    params->verifyDepth = 9;
    params->certFormat = BSL_FORMAT_PEM;
    params->keyFormat = BSL_FORMAT_PEM;
    params->maxConnections = 0;   /* No limit */
    params->provider = provider;
    params->verifyClient = true;
}

static int HandleServerAccept(HITLS_ServerParams *params)
{
    APP_NetworkAddr addr = {0};
    if (ParseConnectString(HITLS_APP_OptGetValueStr(), &addr) == HITLS_APP_SUCCESS) {
        params->bindAddr = addr.host;
        params->port = addr.port;
    }
    return HITLS_APP_SUCCESS;
}
static int HandleServerPort(HITLS_ServerParams *params)
{
    uint32_t port = 0;
    int32_t ret = HITLS_APP_OptGetUint32(HITLS_APP_OptGetValueStr(), &port);
    if (ret != HITLS_APP_SUCCESS) {
        return ret;
    }
    // Port number must be in valid range 1-65535
    if (port == 0 || port > 65535) {
        AppPrintError("Invalid port number: %u (valid range: 1-65535)\n", port);
        return HITLS_APP_OPT_VALUE_INVALID;
    }
    params->port = (int)port;
    return HITLS_APP_SUCCESS;
}

static int HandleServerTLS(HITLS_ServerParams *params)
{
    params->protocol = "tls";
    return HITLS_APP_SUCCESS;
}

static int HandleServerTLS12(HITLS_ServerParams *params)
{
    params->protocol = "tls1_2";
    return HITLS_APP_SUCCESS;
}

static int HandleServerTLS13(HITLS_ServerParams *params)
{
    params->protocol = "tls1_3";
    return HITLS_APP_SUCCESS;
}

static int HandleServerTLCP(HITLS_ServerParams *params)
{
    params->protocol = "tlcp";
    return HITLS_APP_SUCCESS;
}
static int HandleServerDTLCP(HITLS_ServerParams *params)
{
    params->protocol = "dtlcp";
    return HITLS_APP_SUCCESS;
}
static int HandleServerCipher(HITLS_ServerParams *params)
{
    params->cipherSuites = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerCAFile(HITLS_ServerParams *params)
{
    params->caFile = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerChainCAFile(HITLS_ServerParams *params)
{
    params->caChain = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}

static int HandleServerCert(HITLS_ServerParams *params)
{
    params->cert = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}

static int HandleServerKey(HITLS_ServerParams *params)
{
    params->key = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerNoVerify(HITLS_ServerParams *params)
{
    params->verifyClient = false;
    return HITLS_APP_SUCCESS;
}
static int HandleServerTLCPEncCert(HITLS_ServerParams *params)
{
    params->tlcpEncCert = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerTLCPEncKey(HITLS_ServerParams *params)
{
    params->tlcpEncKey = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerTLCPSignCert(HITLS_ServerParams *params)
{
    params->tlcpSignCert = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerTLCPSignKey(HITLS_ServerParams *params)
{
    params->tlcpSignKey = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerAcceptOnce(HITLS_ServerParams *params)
{
    params->acceptOnce = true;
    return HITLS_APP_SUCCESS;
}
static int HandleServerQuiet(HITLS_ServerParams *params)
{
    params->quiet = true;
    return HITLS_APP_SUCCESS;
}
static int HandleServerState(HITLS_ServerParams *params)
{
    params->state = true;
    return HITLS_APP_SUCCESS;
}
static int HandleServerMsg(HITLS_ServerParams *params)
{
    params->showMsg = true;
    return HITLS_APP_SUCCESS;
}
static int HandleServerCertForm(HITLS_ServerParams *params)
{
    HITLS_APP_OptGetFormatType(HITLS_APP_OptGetValueStr(), HITLS_APP_OPT_VALUETYPE_FMT_PEMDER, &params->certFormat);
    return HITLS_APP_SUCCESS;
}
static int HandleServerKeyForm(HITLS_ServerParams *params)
{
    HITLS_APP_OptGetFormatType(HITLS_APP_OptGetValueStr(), HITLS_APP_OPT_VALUETYPE_FMT_PEMDER, &params->keyFormat);
    return HITLS_APP_SUCCESS;
}
static int HandleServerHelp(HITLS_ServerParams *params)
{
    (void)params;
    HITLS_APP_OptHelpPrint(g_serverOptions);
    return HITLS_APP_HELP;
}

#ifdef HITLS_TLS_MTC
static int HandleServerMtc(HITLS_ServerParams *params)
{
    params->mtcMode = true;
    return HITLS_APP_SUCCESS;
}
static int HandleServerMtcCert(HITLS_ServerParams *params)
{
    params->mtcCertFile = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerMtcKey(HITLS_ServerParams *params)
{
    params->mtcKeyFile = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerMtcLandmark(HITLS_ServerParams *params)
{
    params->mtcCertIsLandmark = true;
    return HITLS_APP_SUCCESS;
}
static int HandleServerMtcAnchorId(HITLS_ServerParams *params)
{
    params->mtcAnchorId = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerMtcX509Cert(HITLS_ServerParams *params)
{
    params->mtcX509Cert = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerMtcLandmarkCert(HITLS_ServerParams *params)
{
    params->mtcLandmarkCert = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerMtcX509Key(HITLS_ServerParams *params)
{
    params->mtcX509Key = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleServerMtcLandmarkPattern(HITLS_ServerParams *params)
{
    params->mtcLandmarkPattern = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
#endif

    // 映射表
static const ServerOptHandleFuncMap g_serverOptHandleFuncMap[] = {
    {HITLS_SERVER_OPT_ACCEPT, HandleServerAccept},
    {HITLS_SERVER_OPT_PORT, HandleServerPort},
    {HITLS_SERVER_OPT_TLS, HandleServerTLS},
    {HITLS_SERVER_OPT_TLS1_2, HandleServerTLS12},
    {HITLS_SERVER_OPT_TLS1_3, HandleServerTLS13},
    {HITLS_SERVER_OPT_TLCP, HandleServerTLCP},
    {HITLS_SERVER_OPT_DTLCP, HandleServerDTLCP},
    {HITLS_SERVER_OPT_CIPHER, HandleServerCipher},
    {HITLS_SERVER_OPT_CAFILE, HandleServerCAFile},
    {HITLS_SERVER_OPT_CHAINCAFILE, HandleServerChainCAFile},
    {HITLS_SERVER_OPT_CERT, HandleServerCert},
    {HITLS_SERVER_OPT_KEY, HandleServerKey},
    {HITLS_SERVER_OPT_NO_VERIFY, HandleServerNoVerify},
    {HITLS_SERVER_OPT_TLCP_ENC_CERT, HandleServerTLCPEncCert},
    {HITLS_SERVER_OPT_TLCP_ENC_KEY, HandleServerTLCPEncKey},
    {HITLS_SERVER_OPT_TLCP_SIGN_CERT, HandleServerTLCPSignCert},
    {HITLS_SERVER_OPT_TLCP_SIGN_KEY, HandleServerTLCPSignKey},
    {HITLS_SERVER_OPT_ACCEPT_ONCE, HandleServerAcceptOnce},
    {HITLS_SERVER_OPT_QUIET, HandleServerQuiet},
    {HITLS_SERVER_OPT_STATE, HandleServerState},
    {HITLS_SERVER_OPT_MSG, HandleServerMsg},
    {HITLS_SERVER_OPT_CERTFORM, HandleServerCertForm},
    {HITLS_SERVER_OPT_KEYFORM, HandleServerKeyForm},
    {HITLS_APP_OPT_HELP, HandleServerHelp},
#ifdef HITLS_TLS_MTC
    {HITLS_SERVER_OPT_MTC, HandleServerMtc},
    {HITLS_SERVER_OPT_MTC_CERT, HandleServerMtcCert},
    {HITLS_SERVER_OPT_MTC_KEY, HandleServerMtcKey},
    {HITLS_SERVER_OPT_MTC_LANDMARK, HandleServerMtcLandmark},
    {HITLS_SERVER_OPT_MTC_ANCHOR_ID, HandleServerMtcAnchorId},
    {HITLS_SERVER_OPT_MTC_X509_CERT, HandleServerMtcX509Cert},
    {HITLS_SERVER_OPT_MTC_LANDMARK_CERT, HandleServerMtcLandmarkCert},
    {HITLS_SERVER_OPT_MTC_X509_KEY, HandleServerMtcX509Key},
    {HITLS_SERVER_OPT_MTC_LANDMARK_PATTERN, HandleServerMtcLandmarkPattern},
#endif
};

static int ParseServerOptLoop(HITLS_ServerParams *params)
{
    int ret = HITLS_APP_SUCCESS;
    int optType = HITLS_APP_OPT_ERR;
    while ((ret == HITLS_APP_SUCCESS) && ((optType = HITLS_APP_OptNext()) != HITLS_APP_OPT_EOF)) {
        for (size_t i = 0; i < sizeof(g_serverOptHandleFuncMap)/sizeof(g_serverOptHandleFuncMap[0]); ++i) {
            if (optType == g_serverOptHandleFuncMap[i].optType) {
                ret = g_serverOptHandleFuncMap[i].func(params);
                break;
            }
        }
        HITLS_APP_PROV_CASES(optType, params->provider)
#ifdef HITLS_APP_SM_MODE
        HITLS_APP_SM_CASES(optType, params->smParam);
#endif
    }
    if (HITLS_APP_GetRestOptNum() != 0) {
        AppPrintError("Extra arguments given.\n");
        AppPrintError("pkeyutl: Use -help for summary.\n");
        return HITLS_APP_OPT_UNKOWN;
    }
    return ret;
}

static int32_t CheckSmParam(HITLS_ServerParams *params)
{
#ifdef HITLS_APP_SM_MODE
    if (params->smParam->smTag == 1 && params->smParam->workPath == NULL) {
        AppPrintError("server: The workpath is not specified.\n");
        return HITLS_APP_OPT_VALUE_INVALID;
    }
#else
    (void) params;
#endif
    return HITLS_APP_SUCCESS;
}

static int ParseServerOptions(int argc, char *argv[], HITLS_ServerParams *params, AppProvider *provider)
{
    int ret = HITLS_APP_SUCCESS;
    if (params == NULL || provider == NULL) {
        return HITLS_APP_INVALID_ARG;
    }
    
    InitServerParams(params, provider);
    
    int opt = HITLS_APP_OptBegin(argc, argv, g_serverOptions);
    if (opt !=  HITLS_APP_SUCCESS) {
        AppPrintError("Failed to initialize option parser\n");
        return opt;
    }

    ret = ParseServerOptLoop(params);
    if (ret != HITLS_APP_SUCCESS) {
        if (ret != HITLS_APP_HELP) {
            AppPrintError("Failed to parse server options: 0x%x\n", ret);
        }
        return ret;
    }
    
    HITLS_APP_OptEnd();

    ret = CheckSmParam(params);
    if (ret != HITLS_APP_SUCCESS) {
        return ret;
    }
    return HITLS_APP_SUCCESS;
}

static HITLS_Config *CreateServerConfig(HITLS_ServerParams *params)
{
    if (params == NULL) {
        return NULL;
    }
    
    /* Determine protocol type */
    APP_ProtocolType protocol = ParseProtocolType(params->protocol);
    
    /* Create base configuration */
    HITLS_Config *config = CreateProtocolConfig(protocol, params->provider);
    if (config == NULL) {
        return NULL;
    }
    
    int ret = HITLS_SUCCESS;
    
    /* Configure cipher suites */
    if (params->cipherSuites) {
        ret = ConfigureCipherSuites(config, params->cipherSuites, protocol);
        if (ret != HITLS_APP_SUCCESS) {
            HITLS_CFG_FreeConfig(config);
            return NULL;
        }
    }
    
    /* Configure certificate verification */
    APP_CertConfig certConfig = {
        .caFile = params->caFile,
        .caChain = params->caChain,
        .cert = params->cert,
        .key = params->key,
        .certFormat = params->certFormat,
        .keyFormat = params->keyFormat,
        .tlcpEncCert = params->tlcpEncCert,
        .tlcpEncKey = params->tlcpEncKey,
        .tlcpSignCert = params->tlcpSignCert,
        .tlcpSignKey = params->tlcpSignKey,
        .provider = params->provider,
#ifdef HITLS_APP_SM_MODE
        .smParam = params->smParam,
#endif
    };
    
    ret = ConfCertVerification(config, &certConfig, params->verifyClient, params->verifyDepth);
    if (ret != HITLS_APP_SUCCESS) {
        HITLS_CFG_FreeConfig(config);
        return NULL;
    }
    
    ret = ConfigureProtocolCertificates(config, &certConfig, protocol);
    if (ret != HITLS_APP_SUCCESS) {
        HITLS_CFG_FreeConfig(config);
        return NULL;
    }
    
#ifdef HITLS_TLS_MTC
    if (params->mtcMode) {
        HITLS_MtcServerCfg mtcCfg = {
            .standaloneCert = params->mtcCertFile,
            .landmarkCert = params->mtcLandmarkCert,
            .x509Cert = params->mtcX509Cert,
            .mtcKey = params->mtcKeyFile,
            .x509Key = params->mtcX509Key,
            .anchorId = params->mtcAnchorId,
            .landmarkPattern = params->mtcLandmarkPattern,
            .forceLandmark = params->mtcCertIsLandmark,
        };
        ret = ConfigureMtcServer(config, &mtcCfg);
        if (ret != 0) {
            AppPrintError("MTC server configuration failed: 0x%x\n", ret);
            HITLS_CFG_FreeConfig(config);
            return NULL;
        }
    }
#endif
    if (params->showMsg) {
        HITLS_CFG_SetMsgCb(config, APP_MsgCallback);
        HITLS_CFG_SetInfoCb(config, APP_InfoCallback);
        HITLS_CFG_SetMsgCbArg(config, (void *)"Server");
    }

    return config;
}

static int CreateListenSocket(HITLS_ServerParams *params)
{
    if (params == NULL) {
        return -1;
    }
    
    APP_NetworkAddr addr = {
        .host = params->bindAddr,
        .port = params->port,
    };
    
    int listenFd = -1;
    
    /* Create listen socket based on protocol */
    APP_ProtocolType protocol = ParseProtocolType(params->protocol);
    if (protocol == APP_PROTOCOL_DTLCP) {
        listenFd = CreateUDPListenSocket(&addr, DEFAULT_DTLCP_TIMEOUT);
    } else {
        listenFd = CreateTCPListenSocket(&addr, params->backlog);
    }
    
    if (listenFd < 0) {
        return -1;
    }
    
    if (!params->quiet) {
        AppPrintInfo("Listening on %s:%d (%s)\n", addr.host ? addr.host : "0.0.0.0", params->port,
            protocol == APP_PROTOCOL_DTLCP ? "UDP" : "TCP");
    }
    
    return listenFd;
}

static BSL_UIO *CreateServerUIO(int clientFd, HITLS_ServerParams *params)
{
    BSL_UIO *uio = NULL;
    
    APP_ProtocolType protocol = ParseProtocolType(params->protocol);
    if (protocol == APP_PROTOCOL_DTLCP) {
        uio = BSL_UIO_New(BSL_UIO_UdpMethod());
    } else {
        uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    }
    
    int ret = BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, sizeof(clientFd), &clientFd);
    if (ret != BSL_SUCCESS) {
        AppPrintError("Failed to set socket to UIO: 0x%x\n", ret);
        BSL_UIO_Free(uio);
        return NULL;
    }
    
    return uio;
}

#ifdef HITLS_APP_SM_MODE
static int32_t ReceiveKeyCallback(void *ctx, void *buf, uint32_t len)
{
    uint32_t readLen = 0;
    int32_t ret = HITLS_Read(ctx, buf, len, &readLen);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    if (readLen != len) {
        return HITLS_APP_ERR_SEND_DATA;
    }
    return HITLS_APP_SUCCESS;
}

static int32_t HandleSm(HITLS_Ctx *ctx, HITLS_ServerParams *params)
{
    int32_t ret = HITLS_APP_ReceiveKey(params->provider, params->smParam, -1, -1, ReceiveKeyCallback, ctx);
    if (ret != HITLS_APP_SUCCESS) {
        AppPrintError("server: Failed to receive key: 0x%x\n", ret);
        return ret;
    }
    AppPrintError("server: Received key from client successfully!\n");
    /* Send response */
    const char *response = "Received key successfully!";
    uint32_t written = 0;
    
    ret = HITLS_Write(ctx, (const uint8_t *)response, strlen(response), &written);
    if (ret == HITLS_SUCCESS) {
        if (!params->quiet) {
            AppPrintError("server: Sent %u bytes response to client\n", written);
        }
    } else {
        AppPrintError("server: Failed to send response: 0x%x\n", ret);
    }
    return HITLS_APP_SUCCESS;
}
#endif

#define APP_DEFAULT_READ_DEADLINE_MS   2000
#define APP_DEFAULT_POLL_SLICE_MS      100
#define APP_DEFAULT_MAX_FALLBACK_ITERS 200u

static bool GetMonotonicMs(int64_t *msOut)
{
    struct timespec ts;
    if (msOut == NULL || clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return false;
    }
    *msOut = (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
    return true;
}

static int HandleDefaultClientData(HITLS_Ctx *ctx, HITLS_ServerParams *params)
{
    uint8_t *buffer = (uint8_t *)BSL_SAL_Malloc(HTTP_BUF_MAXLEN + 1);
    if (buffer == NULL) {
        AppPrintError("Failed to alloc memory.\n");
        return HITLS_APP_MEM_ALLOC_FAIL;
    }

    int fd = -1;
    int origFlags = -1;
    bool changedNonblock = false;
    bool isNonblock = false;
    BSL_UIO *uio = HITLS_GetUio(ctx);
    if (uio != NULL && BSL_UIO_Ctrl(uio, BSL_UIO_GET_FD, (int32_t)sizeof(fd), &fd) == BSL_SUCCESS && fd >= 0) {
        origFlags = fcntl(fd, F_GETFL, 0);
        if (origFlags >= 0) {
            if ((origFlags & O_NONBLOCK) != 0) {
                isNonblock = true;
            } else if (fcntl(fd, F_SETFL, origFlags | O_NONBLOCK) == 0) {
                changedNonblock = true;
                isNonblock = true;
            }
        }
    }

    if (!isNonblock) {
        AppPrintError("Failed to configure non-blocking mode for client read\n");
        BSL_SAL_FREE(buffer);
        return HITLS_APP_UIO_FAIL;
    }

    uint32_t readLen = 0;
    int32_t ret = HITLS_REC_NORMAL_RECV_BUF_EMPTY;
    int64_t startMs = 0;
    bool hasClock = GetMonotonicMs(&startMs);
    int64_t deadlineMs = startMs + APP_DEFAULT_READ_DEADLINE_MS;
    uint32_t fallbackIters = 0;
    while (g_loopFlag) {
        ret = HITLS_Read(ctx, buffer, HTTP_BUF_MAXLEN, &readLen);
        if (ret != HITLS_REC_NORMAL_RECV_BUF_EMPTY && ret != HITLS_REC_NORMAL_IO_BUSY) {
            break;
        }
        int waitMs = APP_DEFAULT_POLL_SLICE_MS;
        if (hasClock) {
            int64_t nowMs = 0;
            if (!GetMonotonicMs(&nowMs) || nowMs >= deadlineMs) {
                break;
            }
            int64_t remainMs = deadlineMs - nowMs;
            waitMs = (remainMs > APP_DEFAULT_POLL_SLICE_MS) ? APP_DEFAULT_POLL_SLICE_MS : (int)remainMs;
        } else {
            if (fallbackIters >= APP_DEFAULT_MAX_FALLBACK_ITERS) {
                break;
            }
            fallbackIters++;
            waitMs = 10;
        }
        struct pollfd pfd = {
            .fd = fd,
            .events = (ret == HITLS_REC_NORMAL_IO_BUSY) ? (POLLIN | POLLOUT) : POLLIN,
        };
        int pr = poll(&pfd, 1, waitMs);
        if (pr < 0 && errno != EINTR) {
            break;
        }
        if (pr > 0 && (pfd.revents & (POLLERR | POLLNVAL)) != 0) {
            break;
        }
    }

    if (changedNonblock) {
        (void)fcntl(fd, F_SETFL, origFlags);
    }

    if (ret == HITLS_SUCCESS && readLen > 0) {
        buffer[readLen] = '\0';
        if (!params->quiet) {
            AppPrintInfo("Received %u bytes from client:\n%s\n", readLen, buffer);
        }

        const char *response = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nHello World!";
        uint32_t written = 0;
        ret = HITLS_Write(ctx, (const uint8_t *)response, strlen(response), &written);
        if (ret == HITLS_SUCCESS) {
            if (!params->quiet) {
                AppPrintInfo("Sent %u bytes response to client\n", written);
            }
        } else {
            AppPrintError("Failed to send response: 0x%x\n", ret);
        }
    } else if (ret != HITLS_SUCCESS) {
        AppPrintError("Failed to read client data: 0x%x\n", ret);
    }
    BSL_SAL_FREE(buffer);
    return HITLS_APP_SUCCESS;
}

static int HandleClientConnection(HITLS_Ctx *ctx, HITLS_ServerParams *params)
{
    if (ctx == NULL || params == NULL) {
        return HITLS_APP_INVALID_ARG;
    }

    int ret = HITLS_APP_SUCCESS;

    if (!params->quiet) {
        AppPrintInfo("Starting TLS handshake with client...\n");
    }

    /* Perform handshake */
    do {
        if (!g_loopFlag) {
            return HITLS_APP_SUCCESS;
        }
        ret = HITLS_Accept(ctx);
        if (ret == HITLS_SUCCESS) {
            break;
        }
        if (ret != HITLS_REC_NORMAL_RECV_BUF_EMPTY && ret != HITLS_REC_NORMAL_IO_BUSY) {
            AppPrintInfo("TLS handshake failed: 0x%x\n", ret);
            return HITLS_APP_ERR_HANDSHAKE;
        }
        /* Non-blocking I/O, retry */
        usleep(10000); /* Sleep 10000us. */
    } while (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY);

    if (!params->quiet) {
        AppPrintInfo("TLS handshake completed successfully\n");

        /* Print connection information */
        PrintConnectionInfo(ctx, params->state);
    }
#ifdef HITLS_APP_SM_MODE
    if (params->smParam->smTag == 1) {
        return HandleSm(ctx, params);
    }
#endif
    return HandleDefaultClientData(ctx, params);
}

static void CleanupConnection(HITLS_Ctx *ctx, BSL_UIO *uio, int clientFd)
{
    if (ctx != NULL) {
        int32_t closeRet = HITLS_Close(ctx);
        if (closeRet == HITLS_REC_NORMAL_IO_BUSY) {
            (void)HITLS_Close(ctx);
        }
        HITLS_Free(ctx);
    }
    
    if (uio) {
        BSL_UIO_Free(uio);
    }
    
    if (clientFd >= 0) {
        BSL_SAL_SockClose(clientFd);
    }
}

static int ServerMainLoop(HITLS_Config *config, int listenFd, HITLS_ServerParams *params)
{
    if (config == NULL || listenFd < 0 || params == NULL) {
        return HITLS_APP_INVALID_ARG;
    }
    
    int connections = 0;
    APP_ProtocolType protocol = ParseProtocolType(params->protocol);
    
    if (!params->quiet) {
        AppPrintInfo("Server started, waiting for connections...\n");
    }
    
    while (g_loopFlag) {
        int clientFd = -1;
        BSL_UIO *uio = NULL;
        HITLS_Ctx *ctx = NULL;
        
        if (protocol == APP_PROTOCOL_DTLCP) {
            /* For DTLS, we use the same socket for communication */
            clientFd = listenFd;
        } else {
            clientFd = AcceptTCPConnection(listenFd);
            if (clientFd < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                usleep(10000); /* Sleep 10000us. */
                continue;
            }
            if (clientFd < 0) {
                AppPrintError("Failed to accept connection: %s\n", strerror(errno));
                break;
            }
        }

        /* Create UIO and TLS context */
        uio = CreateServerUIO(clientFd, params);
        ctx = HITLS_New(config);
        if (uio == NULL || ctx == NULL) {
            AppPrintError("Failed to create UIO or TLS context\n");
            CleanupConnection(ctx, uio, (protocol != APP_PROTOCOL_DTLCP) ? clientFd : -1);
            continue;
        }
        
        int ret = HITLS_SetUio(ctx, uio);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("Failed to set UIO: 0x%x\n", ret);
            CleanupConnection(ctx, uio, (protocol != APP_PROTOCOL_DTLCP) ? clientFd : -1);
            continue;
        }
        
        /* Handle client connection */
        ret = HandleClientConnection(ctx, params);
        if (ret != HITLS_APP_SUCCESS) {
            AppPrintError("Failed to handle client connection\n");
        }
        
        CleanupConnection(ctx, uio, (protocol != APP_PROTOCOL_DTLCP) ? clientFd : -1);
        
        connections++;
        
        if (!params->quiet) {
            AppPrintInfo("Connection %d completed\n", connections);
        }
        
        /* Check if we should exit */
        if (params->acceptOnce ||
            (params->maxConnections > 0 && connections >= params->maxConnections)) {
            if (!params->quiet) {
                AppPrintInfo("Reached connection limit, exiting\n");
            }
            break;
        }
    }
    return HITLS_APP_SUCCESS;
}

static void CleanupServerResources(HITLS_Config *config, int listenFd)
{
    if (config) {
        HITLS_CFG_FreeConfig(config);
    }
    
    if (listenFd >= 0) {
        BSL_SAL_SockClose(listenFd);
    }
}

static void SignalHandler(int sig)
{
    (void)sig;
    g_loopFlag = false;
}

#ifdef HITLS_APP_SM_MODE
static void *ThreadPeriodicTask(void *arg)
{
    int i = 0;
    int seconds = 0;
    struct timeval delay;
    AppProvider *provider = (AppProvider *)arg;
    if (provider == NULL) {
        return NULL;
    }
    while (g_loopFlag) {
        if (seconds == 0) {
            (void)HITLS_APP_SM_PeriodicRandomCheck(provider);
        }
        for (i = 0; i < 1000; i++) { /* Sleep 1000 times, total 1s. */
            if (!g_loopFlag) {
                return NULL;
            }
            delay.tv_sec = 0;
            delay.tv_usec = 1000; /* Sleep 1000us. */
            select(0, NULL, NULL, NULL, &delay);
        }
        seconds++;
        if (seconds == 86400) { /* 86400: 24 hours */
            seconds = 0;
        }
    }
    return NULL;
}
#endif

static int32_t CreateConfigAndListenSocket(HITLS_ServerParams *params, HITLS_Config **config, int *listenFd)
{
    /* Create TLS configuration */
    HITLS_Config *configTmp = CreateServerConfig(params);
    if (configTmp == NULL) {
        AppPrintError("Failed to create TLS configuration\n");
        return HITLS_APP_INVALID_ARG;
    }
    
    /* Create listening socket */
    int fd = CreateListenSocket(params);
    if (fd < 0) {
        AppPrintError("Failed to create listening socket\n");
        HITLS_CFG_FreeConfig(configTmp);
        return HITLS_APP_ERR_LISTEN;
    }
    *config = configTmp;
    *listenFd = fd;
    return HITLS_APP_SUCCESS;
}

static void RegisterSignal(void)
{
    (void)signal(SIGCHLD, SIG_IGN);
    (void)signal(SIGPIPE, SIG_IGN);
    (void)signal(SIGINT, SignalHandler);
    (void)signal(SIGTERM, SignalHandler);
}

static int32_t CreateServerThread(ThreadServerArgs *threadArgs1, ThreadServerArgs *threadArgs2,
    AppProvider *appProvider)
{
    (void)threadArgs2;
    (void)appProvider;
    int ret = HITLS_APP_SUCCESS;
    BSL_SAL_ThreadId thread1 = NULL;
#ifdef HITLS_APP_SM_MODE
    BSL_SAL_ThreadId thread2 = NULL;
    BSL_SAL_ThreadId thread3 = NULL;
#endif
    do {
        /* Start first thread for TLCP server */
        ret = BSL_SAL_ThreadCreate(&thread1, ThreadServerMainLoop, threadArgs1);
        if (ret != BSL_SUCCESS) {
            AppPrintError("Failed to create tlcp server thread\n");
            ret = HITLS_APP_SAL_FAIL;
            break;
        }
#ifdef HITLS_APP_SM_MODE
        if (threadArgs1->params->smParam->smTag != 1) {
            break;
        }
        /* Start second thread for DTLCP server */
        ret = BSL_SAL_ThreadCreate(&thread2, ThreadHeartBeatLoop, threadArgs2);
        if (ret != BSL_SUCCESS) {
            AppPrintError("Failed to create dtlcp server thread\n");
            ret = HITLS_APP_SAL_FAIL;
            break;
        }
        /* Start third thread for periodic task */
        ret = BSL_SAL_ThreadCreate(&thread3, ThreadPeriodicTask, appProvider);
        if (ret != BSL_SUCCESS) {
            AppPrintError("Failed to create periodic task thread\n");
            ret = HITLS_APP_SAL_FAIL;
            break;
        }
#endif
    } while (0);

    if (ret != HITLS_APP_SUCCESS) {
        g_loopFlag = false;
    }

    while (g_loopFlag) {
        usleep(500000); /* 500000us */
    }
    BSL_SAL_ThreadClose(thread1);
#ifdef HITLS_APP_SM_MODE
    BSL_SAL_ThreadClose(thread2);
    BSL_SAL_ThreadClose(thread3);
#endif
    if (ret != HITLS_APP_SUCCESS) {
        return ret;
    }

    /* Check return values from both threads */
    if (threadArgs1->ret != HITLS_APP_SUCCESS) {
        AppPrintError("server: tlcp server thread failed with error: 0x%x\n", threadArgs1->ret);
        return threadArgs1->ret;
    }
#ifdef HITLS_APP_SM_MODE
    if (threadArgs1->params->smParam->smTag == 1 && threadArgs2->ret != HITLS_APP_SUCCESS) {
        AppPrintError("server: dtlcp server thread failed with error: 0x%x\n", threadArgs2->ret);
        return threadArgs2->ret;
    }
#endif
    return HITLS_APP_SUCCESS;
}

int HITLS_ServerMain(int argc, char *argv[])
{
    AppProvider appProvider = {NULL, NULL, NULL};
    HITLS_ServerParams params = {0};
#ifdef HITLS_APP_SM_MODE
    HITLS_APP_SM_Param smParam = {0};
    AppInitParam initParam = {CRYPT_RAND_SHA256, &appProvider, &smParam};
    params.smParam = &smParam;
#else
    AppInitParam initParam = {CRYPT_RAND_SHA256, &appProvider};
#endif
    HITLS_Config *config = NULL;
    int listenFd = -1;
    HITLS_Config *dtlcpConfig = NULL;
    int dtlcpListenFd = -1;
    HITLS_ServerParams dtlcpParams = {0};
    ThreadServerArgs threadArgs1 = {0};
    ThreadServerArgs threadArgs2 = {0};
    int ret = HITLS_APP_SUCCESS;
    
    /* Initialize library */
    /* BSL memory callbacks are already set up in BSL module */
    BSL_ERR_Init();
    
    /* Initialize print UIO for error and info output */
    ret = AppPrintErrorUioInit(stderr);
    if (ret != HITLS_APP_SUCCESS) {
        return HITLS_APP_INIT_FAILED;
    }
    
    ret = CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL);
    if (ret != CRYPT_SUCCESS) {
        AppPrintError("Failed to initialize crypto library: 0x%x\n", ret);
        return HITLS_APP_INIT_FAILED;
    }
    
    HITLS_CertMethodInit();
    HITLS_CryptMethodInit();
    
    /* Parse command line options */
    ret = ParseServerOptions(argc, argv, &params, &appProvider);
    if (ret != HITLS_APP_SUCCESS) {
        goto cleanup;
    }
    ret = HITLS_APP_Init(&initParam);
    if (ret != HITLS_APP_SUCCESS) {
        AppPrintError("Failed to initialize app, ret: %d.\n", ret);
        goto cleanup;
    }
    
    ret = CreateConfigAndListenSocket(&params, &config, &listenFd);
    if (ret != HITLS_APP_SUCCESS) {
        goto cleanup;
    }

#ifdef HITLS_APP_SM_MODE
    if (params.smParam->smTag == 1) {
        memcpy(&dtlcpParams, &params, sizeof(dtlcpParams));
        dtlcpParams.protocol = "dtlcp";
        dtlcpParams.port = DEFAULT_DTLCP_PORT;

        ret = CreateConfigAndListenSocket(&dtlcpParams, &dtlcpConfig, &dtlcpListenFd);
        if (ret != HITLS_APP_SUCCESS) {
            goto cleanup;
        }
    }
#endif
    /* Handle SIGCHLD for child processes */
    RegisterSignal();
    
    threadArgs1 = (ThreadServerArgs){config, listenFd, &params, HITLS_APP_SUCCESS};
    threadArgs2 = (ThreadServerArgs){dtlcpConfig, dtlcpListenFd, &dtlcpParams, HITLS_APP_SUCCESS};
    ret = CreateServerThread(&threadArgs1, &threadArgs2, &appProvider);
    if (ret != HITLS_APP_SUCCESS) {
        goto cleanup;
    }
cleanup:
    CleanupServerResources(config, listenFd);
    CleanupServerResources(dtlcpConfig, dtlcpListenFd);
    if (!params.quiet && ret == HITLS_APP_SUCCESS) {
        AppPrintInfo("Server completed successfully\n");
    }
    BSL_SAL_FREE(params.bindAddr);
    HITLS_APP_Deinit(&initParam, ret);
    /* Cleanup print UIO */
    AppPrintErrorUioUnInit();
    
    return ret;
}

#ifdef HITLS_APP_SM_MODE
static int32_t HandleHeartBeat(HITLS_Ctx *ctx)
{
    int ret = HITLS_APP_SUCCESS;
    do {
        if (!g_loopFlag) {
            return HITLS_APP_SUCCESS;
        }
        ret = HITLS_Accept(ctx);
        if (ret == HITLS_SUCCESS) {
            break;
        }
        if (ret != HITLS_REC_NORMAL_RECV_BUF_EMPTY && ret != HITLS_REC_NORMAL_IO_BUSY) {
            AppPrintError("server: TLS handshake failed, errCode: 0x%x.\n", ret);
            return HITLS_APP_ERR_HANDSHAKE;
        }
        /* Non-blocking I/O, retry */
        usleep(10000); /* Sleep 10000us. */
    } while (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY);

    uint8_t buffer[APP_HEARTBEAT_LEN];
    uint32_t readLen = 0;
    
    while (g_loopFlag) {
        ret = HITLS_Read(ctx, buffer, sizeof(buffer), &readLen);
        if (ret == HITLS_CM_LINK_CLOSED) {
            break;
        }
        if (ret != HITLS_SUCCESS || readLen != APP_HEARTBEAT_LEN) {
            AppPrintError("server: Failed to read heartbeat data, errCode: 0x%x, readLen: %u.\n", ret, readLen);
            return ret;
        }
        ret = ParseHeartBeat(buffer, readLen);
        if (ret != HITLS_APP_SUCCESS) {
            AppPrintError("server: Failed to parse heartbeat, errCode: 0x%x.\n", ret);
            return ret;
        }

        readLen = sizeof(buffer);
        ret = GetHeartBeat(buffer, &readLen);
        if (ret != HITLS_APP_SUCCESS) {
            AppPrintError("Failed to get heartbeat: 0x%x\n", ret);
            return ret;
        }
        uint32_t written = 0;
        ret = HITLS_Write(ctx, (const uint8_t *)buffer, readLen, &written);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("Failed to send heartbeat, errCode: 0x%x\n", ret);
            return ret;
        }
    }
    return HITLS_APP_SUCCESS;
}

static int32_t HeartBeatLoop(HITLS_Config *config, int listenFd, HITLS_ServerParams *params)
{
    int ret = HITLS_APP_SUCCESS;
    while (g_loopFlag) {
        BSL_UIO *uio = NULL;
        HITLS_Ctx *ctx = NULL;
        int clientFd = listenFd;
        /* Create UIO and TLS context */
        uio = CreateServerUIO(clientFd, params);
        ctx = HITLS_New(config);
        if (uio == NULL || ctx == NULL) {
            AppPrintError("server: Failed to create UIO or TLS context.\n");
            CleanupConnection(ctx, uio, -1);
            ret = HITLS_APP_ERR_CREATE_CTX;
            break;
        }
        ret = HITLS_SetUio(ctx, uio);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("server: Failed to set UIO, errCode: 0x%x.\n", ret);
            CleanupConnection(ctx, uio, -1);
            ret = HITLS_APP_UIO_FAIL;
            break;
        }
        
        /* Handle client connection */
        ret = HandleHeartBeat(ctx);
        CleanupConnection(ctx, uio, -1);
    }
    g_loopFlag = false;
    return ret;
}
#endif
