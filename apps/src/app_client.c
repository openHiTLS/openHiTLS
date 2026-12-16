/*
 * This file is part of the openHiTLS project.
 *
 * openHiTLS is licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *#include "hitls_config.h"
 *     http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

#include "app_client.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <signal.h>
#include <unistd.h>
#include "app_errno.h"
#include "app_print.h"
#include "app_opt.h"
#include "app_tls_common.h"
#include "app_provider.h"
#include "app_sm.h"
#include "app_keymgmt.h"
#include "app_utils.h"
#include "hitls.h"
#include "hitls_cert.h"
#include "hitls_cert_init.h"
#include "hitls_session.h"
#include "hitls_debug.h"
#include "hitls_psk.h"
#include "hitls_crypt_type.h"
#include "crypt_errno.h"
#include "hitls_crypt_init.h"
#include "bsl_uio.h"
#include "crypt_eal_init.h"
#include "crypt_eal_rand.h"
#include "bsl_sal.h"
#include "bsl_err.h"
#include "sal_net.h"
#include "bsl_log.h"

#define MAX_BUFSIZE (1024 * 8)
#define IS_SUPPORT_GET_EOF 1
#define HEARTBEAT_MISS_COUNT 3
#define HEARTBEAT_INTERVAL 1
#define CLIENT_DEFAULT_PSK_IDENTITY "Client_identity"

/* Client option types */
typedef enum {
    HITLS_CLIENT_OPT_HOST = 2,
    HITLS_CLIENT_OPT_CONNECT,
    HITLS_CLIENT_OPT_VERIFY_HOST,
    HITLS_CLIENT_OPT_PORT,

    /* Protocol options */
    HITLS_CLIENT_OPT_TLS,
    HITLS_CLIENT_OPT_TLS1_2,
    HITLS_CLIENT_OPT_TLS1_3,
    HITLS_CLIENT_OPT_TLCP,
    HITLS_CLIENT_OPT_DTLCP,
    HITLS_CLIENT_OPT_CIPHER,
    HITLS_CLIENT_OPT_PSK_IDENTITY,
    HITLS_CLIENT_OPT_PSK,

    /* Certificate options */
    HITLS_CLIENT_OPT_CAFILE,
    HITLS_CLIENT_OPT_CHAINCAFILE,
    HITLS_CLIENT_OPT_CERT,
    HITLS_CLIENT_OPT_KEY,
    HITLS_CLIENT_OPT_NO_VERIFY,

    /* TLCP options */
    HITLS_CLIENT_OPT_TLCP_ENC_CERT,
    HITLS_CLIENT_OPT_TLCP_ENC_KEY,
    HITLS_CLIENT_OPT_TLCP_SIGN_CERT,
    HITLS_CLIENT_OPT_TLCP_SIGN_KEY,

    /* Output options */
    HITLS_CLIENT_OPT_QUIET,
    HITLS_CLIENT_OPT_STATE,
    HITLS_CLIENT_OPT_MSG,
    HITLS_CLIENT_OPT_PREXIT,

    /* Format options */
    HITLS_CLIENT_OPT_CERTFORM,
    HITLS_CLIENT_OPT_KEYFORM,
    HITLS_APP_PROV_ENUM,
#ifdef HITLS_APP_SM_MODE
    HITLS_SM_OPTIONS_ENUM,
#endif
#ifdef HITLS_TLS_MTC
    HITLS_CLIENT_OPT_MTC,
    HITLS_CLIENT_OPT_MTC_CA_PUBKEY,
    HITLS_CLIENT_OPT_MTC_CERT,
    HITLS_CLIENT_OPT_MTC_KEY,
    HITLS_CLIENT_OPT_MTC_TRUSTED_SUBTREE,
    HITLS_CLIENT_OPT_MTC_ANCHOR_ID,
    HITLS_CLIENT_OPT_MTC_CA_ID,
#endif
    HITLS_CLIENT_OPT_MAX,
} HITLS_ClientOptType;

/* Command line options for client */
static const HITLS_CmdOption g_clientOptions[] = {
    /* Connection options */
    {"host",        HITLS_CLIENT_OPT_HOST,        HITLS_APP_OPT_VALUETYPE_STRING,  "Target hostname or IP address"},
    {"connect",     HITLS_CLIENT_OPT_CONNECT,     HITLS_APP_OPT_VALUETYPE_STRING,  "Connection hostname or IP address (overrides host)"},
    {"verify-host", HITLS_CLIENT_OPT_VERIFY_HOST, HITLS_APP_OPT_VALUETYPE_STRING,  "Certificate verification hostname"},
    {"port",        HITLS_CLIENT_OPT_PORT,        HITLS_APP_OPT_VALUETYPE_UINT,    "Target port number (default 4433)"},

    /* Protocol options */
    {"tls",         HITLS_CLIENT_OPT_TLS,         HITLS_APP_OPT_VALUETYPE_NO_VALUE, "Use TLS protocol (default)"},
    {"tls1_2",      HITLS_CLIENT_OPT_TLS1_2,      HITLS_APP_OPT_VALUETYPE_NO_VALUE, "Use TLS 1.2 only"},
    {"tls1_3",      HITLS_CLIENT_OPT_TLS1_3,      HITLS_APP_OPT_VALUETYPE_NO_VALUE, "Use TLS 1.3 only"},
    {"tlcp",        HITLS_CLIENT_OPT_TLCP,        HITLS_APP_OPT_VALUETYPE_NO_VALUE, "Use TLCP protocol"},
    {"dtlcp",       HITLS_CLIENT_OPT_DTLCP,       HITLS_APP_OPT_VALUETYPE_NO_VALUE, "Use DTLCP protocol"},
    {"cipher",      HITLS_CLIENT_OPT_CIPHER,      HITLS_APP_OPT_VALUETYPE_STRING,   "Specify cipher suites"},
    {"psk_identity", HITLS_CLIENT_OPT_PSK_IDENTITY, HITLS_APP_OPT_VALUETYPE_STRING, "PSK identity"},
    {"psk",         HITLS_CLIENT_OPT_PSK,         HITLS_APP_OPT_VALUETYPE_STRING,   "PSK in hexadecimal"},

    /* Certificate options */
    {"CAfile",      HITLS_CLIENT_OPT_CAFILE,      HITLS_APP_OPT_VALUETYPE_IN_FILE,  "CA certificate file"},
    {"chainCAfile", HITLS_CLIENT_OPT_CHAINCAFILE, HITLS_APP_OPT_VALUETYPE_IN_FILE,  "CA file for certificate chain"},
    {"cert",        HITLS_CLIENT_OPT_CERT,        HITLS_APP_OPT_VALUETYPE_IN_FILE,  "Client certificate for TLS"},
    {"key",         HITLS_CLIENT_OPT_KEY,         HITLS_APP_OPT_VALUETYPE_IN_FILE,  "Client private key for TLS"},
    {"noverify",    HITLS_CLIENT_OPT_NO_VERIFY,   HITLS_APP_OPT_VALUETYPE_NO_VALUE, "Don't verify server certificate"},

    /* TLCP options */
    {"tlcp_enc_cert", HITLS_CLIENT_OPT_TLCP_ENC_CERT, HITLS_APP_OPT_VALUETYPE_IN_FILE, "TLCP encryption certificate"},
    {"tlcp_enc_key",  HITLS_CLIENT_OPT_TLCP_ENC_KEY,  HITLS_APP_OPT_VALUETYPE_IN_FILE, "TLCP encryption private key"},
    {"tlcp_sign_cert", HITLS_CLIENT_OPT_TLCP_SIGN_CERT, HITLS_APP_OPT_VALUETYPE_IN_FILE, "TLCP signature certificate"},
    {"tlcp_sign_key",  HITLS_CLIENT_OPT_TLCP_SIGN_KEY,  HITLS_APP_OPT_VALUETYPE_IN_FILE, "TLCP signature private key"},

    /* Output options */
    {"quiet",       HITLS_CLIENT_OPT_QUIET,       HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Quiet mode"},
    {"state",       HITLS_CLIENT_OPT_STATE,       HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Show handshake state"},
    {"msg",         HITLS_CLIENT_OPT_MSG,         HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Show handshake messages"},
    {"prexit",      HITLS_CLIENT_OPT_PREXIT,      HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Exit after handshake"},

    /* Format options */
    {"certform",    HITLS_CLIENT_OPT_CERTFORM,    HITLS_APP_OPT_VALUETYPE_FMT_PEMDER,  "Certificate format (PEM|DER)"},
    {"keyform",     HITLS_CLIENT_OPT_KEYFORM,     HITLS_APP_OPT_VALUETYPE_FMT_PEMDER,  "Private key format (PEM|DER)"},

    {"help",        HITLS_APP_OPT_HELP,           HITLS_APP_OPT_VALUETYPE_NO_VALUE,    "Show help"},
    HITLS_APP_PROV_OPTIONS,

#ifdef HITLS_APP_SM_MODE
    /* SM mode options */
    HITLS_SM_OPTIONS,
#endif
#ifdef HITLS_TLS_MTC
    {"mtc",           HITLS_CLIENT_OPT_MTC,            HITLS_APP_OPT_VALUETYPE_NO_VALUE, "Enable MTC mode"},
    {"mtc_ca_pubkey", HITLS_CLIENT_OPT_MTC_CA_PUBKEY,  HITLS_APP_OPT_VALUETYPE_IN_FILE,  "CA public key for MTC verification"},
    {"mtc_cert",      HITLS_CLIENT_OPT_MTC_CERT,       HITLS_APP_OPT_VALUETYPE_IN_FILE,  "Client MTC certificate file"},
    {"mtc_key",       HITLS_CLIENT_OPT_MTC_KEY,        HITLS_APP_OPT_VALUETYPE_IN_FILE,  "Client MTC private key file"},
    {"mtc_trusted_subtree", HITLS_CLIENT_OPT_MTC_TRUSTED_SUBTREE, HITLS_APP_OPT_VALUETYPE_IN_FILE, "Trusted subtree JSON for landmark verification"},
    {"mtc_anchor_id", HITLS_CLIENT_OPT_MTC_ANCHOR_ID, HITLS_APP_OPT_VALUETYPE_STRING, "Trust anchor ID (hex OID binary, e.g. 82da4b300e)"},
    {"mtc_ca_id",     HITLS_CLIENT_OPT_MTC_CA_ID,     HITLS_APP_OPT_VALUETYPE_STRING, "CA ID for MTC verification (hex relative-OID)"},
#endif
    {NULL,          0,                            0,                                   NULL}
};

#ifdef HITLS_APP_SM_MODE
/* Thread client parameters structure */
typedef struct {
    HITLS_Ctx *ctx;
    int ret;
} ThreadClientArgs;
#endif

static int32_t CreateConfigAndConnection(HITLS_ClientParams *params, HITLS_Config **config, BSL_UIO **uio,
    HITLS_Ctx **ctx);

static void InitClientParams(HITLS_ClientParams *params, AppProvider *provider)
{
    if (params == NULL || provider == NULL) {
        return;
    }

    /* Set default values */
    params->port = 4433;
    params->connectTimeout = 10;
    params->protocol = NULL;
    params->pskIdentity = CLIENT_DEFAULT_PSK_IDENTITY;
    params->verifyDepth = 9;
    params->certFormat = BSL_FORMAT_PEM;
    params->keyFormat = BSL_FORMAT_PEM;
    params->provider = provider;
    params->verifyNone = false;
}

typedef int (*ClientOptHandleFunc)(HITLS_ClientParams *params);
typedef struct {
    int optType;
    ClientOptHandleFunc func;
} ClientOptHandleFuncMap;

static char *GetClientConnectHost(HITLS_ClientParams *params)
{
    return params->connectHost != NULL ? params->connectHost : params->host;
}

static char *GetClientVerifyHost(HITLS_ClientParams *params)
{
    if (params->verifyHost != NULL) {
        return params->verifyHost;
    }
    return params->host != NULL ? params->host : params->connectHost;
}

static int HandleClientHost(HITLS_ClientParams *params)
{
    params->host = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}

static int HandleClientConnect(HITLS_ClientParams *params)
{
    params->connectHost = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}

static int HandleClientVerifyHost(HITLS_ClientParams *params)
{
    params->verifyHost = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleClientPort(HITLS_ClientParams *params)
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

static int HandleClientTLS(HITLS_ClientParams *params)
{
    params->protocol = "tls";
    return HITLS_APP_SUCCESS;
}

static int HandleClientTLS12(HITLS_ClientParams *params)
{
    params->protocol = "tls1_2";
    return HITLS_APP_SUCCESS;
}

static int HandleClientTLS13(HITLS_ClientParams *params)
{
    params->protocol = "tls1_3";
    return HITLS_APP_SUCCESS;
}

static int HandleClientTLCP(HITLS_ClientParams *params)
{
    params->protocol = "tlcp";
    return HITLS_APP_SUCCESS;
}
static int HandleClientDTLCP(HITLS_ClientParams *params)
{
    params->protocol = "dtlcp";
    return HITLS_APP_SUCCESS;
}
static int HandleClientCipher(HITLS_ClientParams *params)
{
    params->cipherSuites = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleClientPskIdentity(HITLS_ClientParams *params)
{
    params->pskIdentity = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleClientPsk(HITLS_ClientParams *params)
{
    params->pskHex = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleClientCAFile(HITLS_ClientParams *params)
{
    params->caFile = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}

static int HandleClientCAChain(HITLS_ClientParams *params)
{
    params->caChain = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}

static int HandleClientCert(HITLS_ClientParams *params)
{
    params->cert = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}

static int HandleClientKey(HITLS_ClientParams *params)
{
    params->key = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}

static int HandleClientNoVerify(HITLS_ClientParams *params)
{
    params->verifyNone = true;
    return HITLS_APP_SUCCESS;
}
static int HandleClientTLCPEncCert(HITLS_ClientParams *params)
{
    params->tlcpEncCert = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleClientTLCPEncKey(HITLS_ClientParams *params)
{
    params->tlcpEncKey = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}

static int HandleClientTLCPSignCert(HITLS_ClientParams *params)
{
    params->tlcpSignCert = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleClientTLCPSignKey(HITLS_ClientParams *params)
{
    params->tlcpSignKey = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleClientQuiet(HITLS_ClientParams *params)
{
    params->quiet = true;
    return HITLS_APP_SUCCESS;
}
static int HandleClientState(HITLS_ClientParams *params)
{
    params->state = true;
    return HITLS_APP_SUCCESS;
}
static int HandleClientMsg(HITLS_ClientParams *params)
{
    params->showMsg = true;
    return HITLS_APP_SUCCESS;
}
static int HandleClientPrexit(HITLS_ClientParams *params)
{
    params->prexit = true;
    return HITLS_APP_SUCCESS;
}

static int HandleClientCertForm(HITLS_ClientParams *params)
{
    return HITLS_APP_OptGetFormatType(HITLS_APP_OptGetValueStr(),
        HITLS_APP_OPT_VALUETYPE_FMT_PEMDER, &params->certFormat);
}
static int HandleClientKeyForm(HITLS_ClientParams *params)
{
    return HITLS_APP_OptGetFormatType(HITLS_APP_OptGetValueStr(),
        HITLS_APP_OPT_VALUETYPE_FMT_PEMDER, &params->keyFormat);
}
static int HandleClientHelp(HITLS_ClientParams *params)
{
    (void)params; // Unused parameter
    HITLS_APP_OptHelpPrint(g_clientOptions);
    return HITLS_APP_HELP;
}

#ifdef HITLS_TLS_MTC
static int HandleClientMtc(HITLS_ClientParams *params)
{
    params->mtcMode = true;
    return HITLS_APP_SUCCESS;
}
static int HandleClientMtcCaPubKey(HITLS_ClientParams *params)
{
    params->mtcCaPubKeyFile = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleClientMtcCert(HITLS_ClientParams *params)
{
    params->mtcCertFile = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleClientMtcKey(HITLS_ClientParams *params)
{
    params->mtcKeyFile = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleClientMtcTrustedSubtree(HITLS_ClientParams *params)
{
    params->mtcTrustedSubtreeFile = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleClientMtcAnchorId(HITLS_ClientParams *params)
{
    params->mtcAnchorId = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
static int HandleClientMtcCaId(HITLS_ClientParams *params)
{
    params->mtcCaId = HITLS_APP_OptGetValueStr();
    return HITLS_APP_SUCCESS;
}
#endif

static const ClientOptHandleFuncMap g_clientOptHandleFuncMap[] = {
    {HITLS_CLIENT_OPT_HOST, HandleClientHost},
    {HITLS_CLIENT_OPT_CONNECT, HandleClientConnect},
    {HITLS_CLIENT_OPT_VERIFY_HOST, HandleClientVerifyHost},
    {HITLS_CLIENT_OPT_PORT, HandleClientPort},
    {HITLS_CLIENT_OPT_TLS, HandleClientTLS},
    {HITLS_CLIENT_OPT_TLS1_2, HandleClientTLS12},
    {HITLS_CLIENT_OPT_TLS1_3, HandleClientTLS13},
    {HITLS_CLIENT_OPT_TLCP, HandleClientTLCP},
    {HITLS_CLIENT_OPT_DTLCP, HandleClientDTLCP},
    {HITLS_CLIENT_OPT_CIPHER, HandleClientCipher},
    {HITLS_CLIENT_OPT_PSK_IDENTITY, HandleClientPskIdentity},
    {HITLS_CLIENT_OPT_PSK, HandleClientPsk},
    {HITLS_CLIENT_OPT_CAFILE, HandleClientCAFile},
    {HITLS_CLIENT_OPT_CHAINCAFILE, HandleClientCAChain},
    {HITLS_CLIENT_OPT_CERT, HandleClientCert},
    {HITLS_CLIENT_OPT_KEY, HandleClientKey},
    {HITLS_CLIENT_OPT_NO_VERIFY, HandleClientNoVerify},
    {HITLS_CLIENT_OPT_TLCP_ENC_CERT, HandleClientTLCPEncCert},
    {HITLS_CLIENT_OPT_TLCP_ENC_KEY, HandleClientTLCPEncKey},
    {HITLS_CLIENT_OPT_TLCP_SIGN_CERT, HandleClientTLCPSignCert},
    {HITLS_CLIENT_OPT_TLCP_SIGN_KEY, HandleClientTLCPSignKey},
    {HITLS_CLIENT_OPT_QUIET, HandleClientQuiet},
    {HITLS_CLIENT_OPT_STATE, HandleClientState},
    {HITLS_CLIENT_OPT_MSG, HandleClientMsg},
    {HITLS_CLIENT_OPT_PREXIT, HandleClientPrexit},
    {HITLS_CLIENT_OPT_CERTFORM, HandleClientCertForm},
    {HITLS_CLIENT_OPT_KEYFORM, HandleClientKeyForm},
    {HITLS_APP_OPT_HELP, HandleClientHelp},
#ifdef HITLS_TLS_MTC
    {HITLS_CLIENT_OPT_MTC, HandleClientMtc},
    {HITLS_CLIENT_OPT_MTC_CA_PUBKEY, HandleClientMtcCaPubKey},
    {HITLS_CLIENT_OPT_MTC_CERT, HandleClientMtcCert},
    {HITLS_CLIENT_OPT_MTC_KEY, HandleClientMtcKey},
    {HITLS_CLIENT_OPT_MTC_TRUSTED_SUBTREE, HandleClientMtcTrustedSubtree},
    {HITLS_CLIENT_OPT_MTC_ANCHOR_ID, HandleClientMtcAnchorId},
    {HITLS_CLIENT_OPT_MTC_CA_ID, HandleClientMtcCaId},
#endif
};

static int ParseClientOptLoop(HITLS_ClientParams *params)
{
    int ret = HITLS_APP_SUCCESS;
    int opt;
    while ((opt = HITLS_APP_OptNext()) != HITLS_APP_OPT_EOF && ret == HITLS_APP_SUCCESS) {
        for (size_t i = 0; i < sizeof(g_clientOptHandleFuncMap)/sizeof(g_clientOptHandleFuncMap[0]); ++i) {
            if (g_clientOptHandleFuncMap[i].optType == opt) {
                ret = g_clientOptHandleFuncMap[i].func(params);
                break;
            }
        }
        HITLS_APP_PROV_CASES(opt, params->provider)
#ifdef HITLS_APP_SM_MODE
        HITLS_APP_SM_CASES(opt, params->smParam);
#endif
    }
    if (HITLS_APP_GetRestOptNum() != 0) {
        AppPrintError("client: Extra arguments given.\n");
        AppPrintError("client: Use -help for summary.\n");
        return HITLS_APP_OPT_UNKOWN;
    }
    return ret;
}

static int32_t CheckSmParam(HITLS_ClientParams *params)
{
#ifdef HITLS_APP_SM_MODE
    if (params->smParam->smTag == 1) {
        if (params->smParam->uuid == NULL) {
            AppPrintError("client: The uuid is not specified.\n");
            return HITLS_APP_OPT_VALUE_INVALID;
        }
        if (params->smParam->workPath == NULL) {
            AppPrintError("client: The workpath is not specified.\n");
            return HITLS_APP_OPT_VALUE_INVALID;
        }
    }
#else
    (void) params;
#endif
    return HITLS_APP_SUCCESS;
}

static int32_t ParseClientPsk(HITLS_ClientParams *params)
{
    if (params->pskHex == NULL) {
        return HITLS_APP_SUCCESS;
    }
    APP_ProtocolType protocol = ParseProtocolType(params->protocol);
    if (protocol == APP_PROTOCOL_TLCP || protocol == APP_PROTOCOL_DTLCP) {
        AppPrintError("client: PSK options are only supported with TLS\n");
        return HITLS_APP_OPT_VALUE_INVALID;
    }

    size_t identityLen = strlen(params->pskIdentity);
    if (identityLen == 0 || identityLen + 1 > HS_PSK_IDENTITY_MAX_LEN) {
        AppPrintError("client: PSK identity must be a non-empty string no longer than 255 bytes\n");
        return HITLS_APP_OPT_VALUE_INVALID;
    }

    size_t hexLen = strlen(params->pskHex);
    if (hexLen == 0 || (hexLen & 1u) != 0 || hexLen > HS_PSK_MAX_LEN * 2u) {
        AppPrintError("client: PSK must be a non-empty, even-length hexadecimal string\n");
        return HITLS_APP_OPT_VALUE_INVALID;
    }

    uint32_t pskLen = (uint32_t)(hexLen / 2u);
    uint8_t *psk = BSL_SAL_Malloc(pskLen);
    if (psk == NULL) {
        return HITLS_APP_MEM_ALLOC_FAIL;
    }
    int32_t ret = HITLS_APP_HexToBytes(params->pskHex, psk, &pskLen);
    if (ret != HITLS_APP_SUCCESS) {
        BSL_SAL_ClearFree(psk, pskLen);
        return ret;
    }
    params->psk = psk;
    params->pskLen = pskLen;
    return HITLS_APP_SUCCESS;
}

int ParseClientOptions(int argc, char *argv[], HITLS_ClientParams *params, AppProvider *provider)
{
    if (params == NULL) {
        return HITLS_APP_INVALID_ARG;
    }

    InitClientParams(params, provider);

    int opt = HITLS_APP_OptBegin(argc, argv, g_clientOptions);
    if (opt !=  HITLS_APP_SUCCESS) {
        AppPrintError("client: Failed to initialize option parser\n");
        return opt;
    }

    int loopRet = ParseClientOptLoop(params);
    if (loopRet != HITLS_APP_SUCCESS) {
        if (loopRet != HITLS_APP_HELP) {
            AppPrintError("client: Failed to parse client options: 0x%x\n", loopRet);
        }
        return loopRet;
    }

    HITLS_APP_OptEnd();

    /* Validate required parameters */
    if (GetClientConnectHost(params) == NULL) {
        AppPrintError("client: Host or connect address must be specified\n");
        return HITLS_APP_INVALID_ARG;
    }

    int32_t ret = CheckSmParam(params);
    if (ret != HITLS_APP_SUCCESS) {
        return ret;
    }

    return ParseClientPsk(params);
}

static uint32_t ClientPskCallback(HITLS_Ctx *ctx, const uint8_t *hint, uint8_t *identity,
    uint32_t maxIdentityLen, uint8_t *psk, uint32_t maxPskLen)
{
    (void)hint;
    HITLS_ClientParams *params = HITLS_GetUserData(ctx);
    if (params == NULL || params->psk == NULL || params->pskIdentity == NULL) {
        return 0;
    }
    size_t identityLen = strlen(params->pskIdentity);
    if (identityLen + 1 > maxIdentityLen || params->pskLen > maxPskLen) {
        return 0;
    }
    (void)memcpy(identity, params->pskIdentity, identityLen + 1);
    (void)memcpy(psk, params->psk, params->pskLen);
    return params->pskLen;
}

static int32_t ClientPskUseSessionCallback(HITLS_Ctx *ctx, uint32_t hashAlgo, const uint8_t **id,
    uint32_t *idLen, HITLS_Session **session)
{
    if (id == NULL || idLen == NULL || session == NULL) {
        return HITLS_PSK_USE_SESSION_CB_FAIL;
    }
    *id = NULL;
    *idLen = 0;
    *session = NULL;

    HITLS_ClientParams *params = HITLS_GetUserData(ctx);
    if (params == NULL || params->psk == NULL || params->pskIdentity == NULL) {
        return HITLS_PSK_USE_SESSION_CB_FAIL;
    }
    if (hashAlgo != HITLS_HASH_BUTT && hashAlgo != HITLS_HASH_SHA_256) {
        return HITLS_PSK_USE_SESSION_CB_SUCCESS;
    }

    HITLS_Session *pskSession = HITLS_SESS_New();
    if (pskSession == NULL) {
        return HITLS_PSK_USE_SESSION_CB_FAIL;
    }
    int32_t ret = HITLS_SESS_SetMasterKey(pskSession, params->psk, params->pskLen);
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_SESS_SetCipherSuite(pskSession, HITLS_AES_128_GCM_SHA256);
    }
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_SESS_SetProtocolVersion(pskSession, HITLS_VERSION_TLS13);
    }
    if (ret != HITLS_SUCCESS) {
        HITLS_SESS_Free(pskSession);
        return HITLS_PSK_USE_SESSION_CB_FAIL;
    }

    *id = (const uint8_t *)params->pskIdentity;
    *idLen = (uint32_t)strlen(params->pskIdentity);
    *session = pskSession;
    return HITLS_PSK_USE_SESSION_CB_SUCCESS;
}

static int32_t ConfigureClientPsk(HITLS_Config *config, HITLS_ClientParams *params)
{
    if (params->psk == NULL) {
        return HITLS_APP_SUCCESS;
    }
    int32_t ret = HITLS_CFG_SetPskClientCallback(config, ClientPskCallback);
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_CFG_SetPskUseSessionCallback(config, ClientPskUseSessionCallback);
    }
    if (ret != HITLS_SUCCESS) {
        AppPrintError("client: Failed to configure PSK: 0x%x\n", ret);
        return HITLS_APP_INVALID_ARG;
    }
    return HITLS_APP_SUCCESS;
}

static HITLS_Config *CreateClientConfig(HITLS_ClientParams *params)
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

    ret = ConfigureClientPsk(config, params);
    if (ret != HITLS_APP_SUCCESS) {
        HITLS_CFG_FreeConfig(config);
        return NULL;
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

    ret = ConfCertVerification(config, &certConfig, !params->verifyNone, params->verifyDepth);
    if (ret != HITLS_APP_SUCCESS) {
        HITLS_CFG_FreeConfig(config);
        return NULL;
    }
    if (!params->verifyNone) {
        ret = HITLS_CFG_SetHost(config, GetClientVerifyHost(params));
        if (ret != HITLS_SUCCESS) {
            AppPrintError("Failed to set verification host: 0x%x\n", ret);
            HITLS_CFG_FreeConfig(config);
            return NULL;
        }
    }

    /* Configure client certificate if provided. */
    ret = ConfigureProtocolCertificates(config, &certConfig, protocol);
    if (ret != HITLS_APP_SUCCESS) {
        HITLS_CFG_FreeConfig(config);
        return NULL;
    }

#ifdef HITLS_TLS_MTC
    if (params->mtcMode) {
        ret = ConfigureMtcClient(config, params->mtcCaPubKeyFile, params->mtcCertFile, params->mtcKeyFile,
            params->mtcCaId, params->mtcTrustedSubtreeFile);
        if (ret != 0) {
            AppPrintError("MTC client configuration failed: 0x%x\n", ret);
            HITLS_CFG_FreeConfig(config);
            return NULL;
        }
        if (params->mtcAnchorId != NULL) {
            uint8_t wire[1u + 32u];
            uint32_t idLen = 32u;
            size_t hexLen = strlen(params->mtcAnchorId);
            if (hexLen == 0 || (hexLen % 2u) != 0 || hexLen > 32u * 2u) {
                AppPrintError("MTC client: invalid --mtc_anchor_id (expected even-length hex of 1..32 bytes)\n");
                HITLS_CFG_FreeConfig(config);
                return NULL;
            }
            if (HITLS_APP_HexToBytes(params->mtcAnchorId, wire + 1u, &idLen) != HITLS_APP_SUCCESS ||
                idLen == 0 || idLen > 32u) {
                AppPrintError("MTC client: invalid --mtc_anchor_id hex\n");
                HITLS_CFG_FreeConfig(config);
                return NULL;
            }
            wire[0] = (uint8_t)idLen;
            ret = HITLS_CFG_SetRequestedTrustAnchorIds(config, wire, 1u + idLen);
            if (ret != HITLS_SUCCESS) {
                AppPrintError("MTC client: invalid --mtc_anchor_id (0x%x)\n", ret);
                HITLS_CFG_FreeConfig(config);
                return NULL;
            }
        }
    }
#endif

    /* Configure message callback for -msg option */
    if (params->showMsg) {
        HITLS_CFG_SetMsgCb(config, APP_MsgCallback);
        HITLS_CFG_SetInfoCb(config, APP_InfoCallback);
        HITLS_CFG_SetMsgCbArg(config, (void *)"Client");
    }

    return config;
}

static BSL_UIO *CreateClientConnection(HITLS_ClientParams *params)
{
    if (params == NULL) {
        return NULL;
    }
    char *connectHost = GetClientConnectHost(params);
    if (connectHost == NULL) {
        return NULL;
    }

    APP_NetworkAddr addr = {
        .host = connectHost,
        .port = params->port,
    };

    int sockfd = -1;
    BSL_UIO *uio = NULL;

    /* Create socket based on protocol */
    APP_ProtocolType protocol = ParseProtocolType(params->protocol);
    if (protocol == APP_PROTOCOL_DTLCP) {
        sockfd = CreateUDPSocket(&addr, params->connectTimeout);
        uio = BSL_UIO_New(BSL_UIO_UdpMethod());
    } else {
        sockfd = CreateTCPSocket(&addr, params->connectTimeout);
        uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    }

    if (sockfd < 0 || uio == NULL) {
        if (sockfd >= 0) {
            BSL_SAL_SockClose(sockfd);
        }
        if (uio) {
            BSL_UIO_Free(uio);
        }
        return NULL;
    }

    /* Set socket to UIO */
    int ret = BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, sizeof(sockfd), &sockfd);
    if (ret != BSL_SUCCESS) {
        AppPrintError("client: Failed to set socket to UIO: 0x%x\n", ret);
        BSL_SAL_SockClose(sockfd);
        BSL_UIO_Free(uio);
        return NULL;
    }

    if (protocol == APP_PROTOCOL_DTLCP) {
        BSL_SAL_SockAddr serverAddr = NULL;
        ret = SAL_SockAddrNew(&serverAddr);
        if (ret != BSL_SUCCESS) {
            BSL_UIO_Free(uio);
            BSL_SAL_SockClose(sockfd);
            return NULL;
        }
        int32_t addrLen = (int32_t)SAL_SockAddrSize(serverAddr);
        if (getpeername(sockfd, (struct sockaddr*)serverAddr, (socklen_t *)&addrLen) == 0) {
            ret = BSL_UIO_Ctrl(uio, BSL_UIO_UDP_SET_CONNECTED, addrLen, serverAddr);
            if (ret != BSL_SUCCESS) {
                SAL_SockAddrFree(serverAddr);
                BSL_SAL_SockClose(sockfd);
                BSL_UIO_Free(uio);
                return NULL;
            }
        }
        SAL_SockAddrFree(serverAddr);
    }

    BSL_UIO_SetInit(uio, true);

    if (!params->quiet) {
        AppPrintInfo("Connected to %s:%d\n", connectHost, params->port);
    }

    return uio;
}

static int PerformClientHandshake(HITLS_Ctx *ctx, HITLS_ClientParams *params)
{
    if (ctx == NULL || params == NULL) {
        return HITLS_APP_INVALID_ARG;
    }

    if (!params->quiet) {
        AppPrintInfo("Starting TLS handshake...\n");
    }

    /* Perform handshake */
    int ret;
    do {
        ret = HITLS_Connect(ctx);
        if (ret == HITLS_SUCCESS) {
            break;
        }
        if (ret != HITLS_REC_NORMAL_RECV_BUF_EMPTY && ret != HITLS_REC_NORMAL_IO_BUSY) {
            AppPrintError("client: TLS handshake failed: 0x%x\n", ret);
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

    return HITLS_APP_SUCCESS;
}

#ifdef HITLS_APP_SM_MODE
static int32_t SendKeyCallback(void *ctx, const void *buf, uint32_t len)
{
    uint32_t written = 0;
    int32_t ret = HITLS_Write(ctx, (const uint8_t *)buf, len, &written);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    if (written != len) {
        return HITLS_APP_ERR_SEND_DATA;
    }
    return HITLS_APP_SUCCESS;
}

static int32_t HandleSm(HITLS_Ctx *ctx, HITLS_ClientParams *params)
{
    int32_t ret = HITLS_APP_SendKey(params->provider, params->smParam, SendKeyCallback, ctx);
    if (ret != HITLS_APP_SUCCESS) {
        AppPrintError("client: Failed to send key: 0x%x\n", ret);
        return ret;
    }
    AppPrintError("client: Sent key to server successfully!\n");
    uint8_t *buffer = (uint8_t *)BSL_SAL_Malloc(MAX_BUFSIZE);
    if (buffer == NULL) {
        AppPrintError("client: Failed to alloc memory.\n");
        return HITLS_APP_MEM_ALLOC_FAIL;
    }
    uint32_t readLen = 0;

    ret = HITLS_Read(ctx, buffer, MAX_BUFSIZE - 1, &readLen);
    if (ret == HITLS_SUCCESS && readLen > 0) {
        buffer[readLen] = '\0';
        if (!params->quiet) {
            AppPrintError("client: Received %u bytes:\n%s\n", readLen, buffer);
        }
    } else if (ret != HITLS_SUCCESS) {
        AppPrintError("client: Failed to read response: 0x%x\n", ret);
    }
    BSL_SAL_FREE(buffer);
    return ret;
}
#endif

static int HandleClientDataExchange(HITLS_Ctx *ctx, HITLS_ClientParams *params)
{
    if (ctx == NULL || params == NULL) {
        return HITLS_APP_INVALID_ARG;
    }

#ifdef HITLS_APP_SM_MODE
    if (params->smParam->smTag == 1) {
        return HandleSm(ctx, params);
    }
#endif
    
    int ret = HITLS_APP_SUCCESS;
    bool isEof = false;
    uint32_t readLen = 0;
    BSL_UIO *readUio = HITLS_APP_UioOpen(NULL, 'r', 0);
    if (readUio == NULL) {
        AppPrintError("client: Failed to open stdin\n");
        return HITLS_APP_UIO_FAIL;
    }
    /* Interactive mode if no specific data to send */
    if (!params->prexit) {
        if (!params->quiet) {
            AppPrintInfo("Interactive mode - type messages (Ctrl+C to exit):\n");
        }
        char *inputBuffer = (char *)BSL_SAL_Malloc(HTTP_BUF_MAXLEN + 1);
        if (inputBuffer == NULL) {
            BSL_UIO_Free(readUio);
            AppPrintError("client: Failed to alloc memory.\n");
            return HITLS_APP_MEM_ALLOC_FAIL;
        }
        uint8_t *response = (uint8_t *)BSL_SAL_Malloc(HTTP_BUF_MAXLEN + 1);
        if (response == NULL) {
            BSL_UIO_Free(readUio);
            BSL_SAL_FREE(inputBuffer);
            AppPrintError("client: Failed to alloc memory.\n");
            return HITLS_APP_MEM_ALLOC_FAIL;
        }
        while (BSL_UIO_Ctrl(readUio, BSL_UIO_FILE_GET_EOF, IS_SUPPORT_GET_EOF, &isEof) == BSL_SUCCESS && !isEof) {
            if (BSL_UIO_Read(readUio, inputBuffer, HTTP_BUF_MAXLEN, &readLen) != BSL_SUCCESS) {
                AppPrintError("client: Failed to obtain the content from the STDIN\n");
                ret = HITLS_APP_STDIN_FAIL;
                break;
            }
            if (readLen > 0 && inputBuffer[readLen - 1] == '\n') {
                inputBuffer[readLen - 1] = '\0';
                readLen--;
            }
            if (readLen == 0) {
                continue;
            }
            uint32_t written = 0;
            ret = HITLS_Write(ctx, (const uint8_t *)inputBuffer, readLen, &written);
            if (ret != HITLS_SUCCESS) {
                AppPrintError("client: Failed to send data: 0x%x\n", ret);
                break;
            }
            
            /* Try to read response */
            uint32_t read_len = 0;
            ret = HITLS_Read(ctx, response, HTTP_BUF_MAXLEN, &read_len);
            if (ret == HITLS_SUCCESS && read_len > 0) {
                response[read_len] = '\0';
                AppPrintInfo("Response: %s\n", response);
            }
            ret = HITLS_APP_SUCCESS;
        }
        BSL_SAL_FREE(inputBuffer);
        BSL_SAL_FREE(response);
    }
    BSL_UIO_Free(readUio);
    return ret;
}

static void CleanupClientResources(HITLS_Ctx *ctx, HITLS_Config *config, BSL_UIO *uio)
{
    if (ctx != NULL) {
        int32_t closeRet = HITLS_Close(ctx);
        if (closeRet == HITLS_REC_NORMAL_IO_BUSY) {
            (void)HITLS_Close(ctx);
        }
        HITLS_Free(ctx);
    }

    if (config) {
        HITLS_CFG_FreeConfig(config);
    }

    if (uio) {
        /* Close socket */
        int fd = -1;
        BSL_UIO_Ctrl(uio, BSL_UIO_GET_FD, 0, &fd);
        if (fd >= 0) {
            BSL_SAL_SockClose(fd);
        }
        BSL_UIO_Free(uio);
    }
}

static void ClearClientSensitiveData(HITLS_ClientParams *params)
{
    if (params->psk != NULL) {
        BSL_SAL_ClearFree(params->psk, params->pskLen);
        params->psk = NULL;
        params->pskLen = 0;
    }
}
#ifdef HITLS_APP_SM_MODE
static volatile bool g_serverOk = false;
static volatile bool g_loopFlag = true;

static int32_t ReceiveHeartBeat(HITLS_Ctx *ctx)
{
    uint8_t buffer[APP_HEARTBEAT_LEN] = {0};
    uint32_t len = sizeof(buffer);
    uint32_t readLen = 0;
    int32_t ret = HITLS_Read(ctx, buffer, len, &readLen);
    if (ret != HITLS_APP_SUCCESS) {
        return ret;
    }

    ret = ParseHeartBeat(buffer, readLen);
    if (ret != HITLS_APP_SUCCESS) {
        return ret;
    }
    return HITLS_APP_SUCCESS;
}

static int32_t SendHeartBeat(HITLS_Ctx *ctx)
{
    uint8_t buffer[APP_HEARTBEAT_LEN] = {0};
    uint32_t len = sizeof(buffer);
    uint32_t written = 0;
    int32_t ret = GetHeartBeat(buffer, &len);
    if (ret != HITLS_APP_SUCCESS) {
        return ret;
    }
    (void)HITLS_Write(ctx, buffer, len, &written);
    return HITLS_APP_SUCCESS;
}

static int32_t SendAndReceiveHeartBeat(HITLS_Ctx *ctx, uint32_t *missedCount)
{
    int32_t ret = SendHeartBeat(ctx);
    if (ret != HITLS_APP_SUCCESS) {
        g_serverOk = false;
        return ret;
    }
    ret = ReceiveHeartBeat(ctx);
    if (ret != HITLS_APP_SUCCESS) {
        (*missedCount)++;
        g_serverOk = false;
        return HITLS_APP_SUCCESS;
    }
    *missedCount = 0;
    g_serverOk = true;
    return ret;
}

static int32_t HandleOneHeartBeat(HITLS_Ctx *ctx)
{
    uint32_t missedCount = 0;
    int32_t ret = HITLS_APP_SUCCESS;

    ret = SendAndReceiveHeartBeat(ctx, &missedCount);
    if (ret != HITLS_APP_SUCCESS) {
        return ret;
    }

    while (g_loopFlag) {
        BSL_SAL_Sleep(HEARTBEAT_INTERVAL);
        ret = SendAndReceiveHeartBeat(ctx, &missedCount);
        if (ret != HITLS_APP_SUCCESS) {
            return ret;
        }
        if (missedCount > HEARTBEAT_MISS_COUNT) {
            break;
        }
    }
    return ret;
}

/* Thread server function */
static void *ThreadClientMainLoop(void *arg)
{
    ThreadClientArgs *threadArgs = (ThreadClientArgs *)arg;
    if (threadArgs == NULL) {
        return NULL;
    }

    threadArgs->ret = HandleOneHeartBeat(threadArgs->ctx);
    return NULL;
}

static int32_t ConfirmAction(void)
{
    char readBuf[4] = {0}; // 4 byte for 'yes'.
    uint32_t readLen = 0;
    AppPrintInfo("client: Please enter 'y' to confirm send key to server\n");

    BSL_UIO *rUio = HITLS_APP_UioOpen(NULL, 'r', 0);
    if (rUio == NULL) {
        AppPrintError("client: Failed to open the stdin.\n");
        return HITLS_APP_UIO_FAIL;
    }
    if (BSL_UIO_Read(rUio, readBuf, sizeof(readBuf) - 1, &readLen) != BSL_SUCCESS) {
        AppPrintError("client: Failed to obtain the content from the STDIN\n");
        BSL_UIO_Free(rUio);
        return HITLS_APP_UIO_FAIL;
    }
    BSL_UIO_Free(rUio);
    if (readLen == 0) {
        AppPrintError("client: Failed to read the input content\n");
        return HITLS_APP_STDIN_FAIL;
    }

    /* Remove trailing newline if present */
    if (readLen > 0 && readBuf[readLen - 1] == '\n') {
        readBuf[readLen - 1] = '\0';
    }

    if (strcmp(readBuf, "y") != 0 && strcmp(readBuf, "Y") != 0 && strcmp(readBuf, "yes") != 0 &&
        strcmp(readBuf, "YES") != 0 && strcmp(readBuf, "Yes") != 0) {
        AppPrintError("client: Cancel send key to server.\n");
        return HITLS_APP_INVALID_ARG;
    }
    return HITLS_APP_SUCCESS;
}

static int32_t SendHeartBeatAndConfirm(HITLS_ClientParams *params)
{
    int ret = HITLS_APP_SUCCESS;
    HITLS_Config *dtlcpConfig = NULL;
    BSL_UIO *dtlcpUio = NULL;
    HITLS_Ctx *dtlcpCtx = NULL;
    HITLS_ClientParams dtlcpParams = {0};
    memcpy(&dtlcpParams, params, sizeof(dtlcpParams));
    dtlcpParams.protocol = "dtlcp";
    dtlcpParams.port = DEFAULT_DTLCP_PORT;

    do {
        ret = CreateConfigAndConnection(&dtlcpParams, &dtlcpConfig, &dtlcpUio, &dtlcpCtx);
        if (ret != HITLS_APP_SUCCESS) {
            AppPrintError("client: Failed to create config and connection: 0x%x\n", ret);
            break;
        }

        BSL_SAL_ThreadId thread = NULL;
        ThreadClientArgs threadArgs = {dtlcpCtx, 0};
        ret = BSL_SAL_ThreadCreate(&thread, ThreadClientMainLoop, &threadArgs);
        if (ret != BSL_SUCCESS) {
            AppPrintError("client: Failed to create dtlcp client thread.\n");
            ret = HITLS_APP_SAL_FAIL;
            break;
        }
        ret = ConfirmAction();
        g_loopFlag = false;
        BSL_SAL_ThreadClose(thread);
        if (ret != HITLS_APP_SUCCESS) {
            break;
        }
        if (threadArgs.ret != HITLS_APP_SUCCESS) {
            AppPrintError("client: Dtlcp client thread failed with errCode: 0x%x.\n", threadArgs.ret);
            ret = threadArgs.ret;
            break;
        }
        if (!g_serverOk) {
            AppPrintError("client: Server is not ok.\n");
            ret = HITLS_APP_ERR_CONNECT;
            break;
        }
    } while (0);
    CleanupClientResources(dtlcpCtx, dtlcpConfig, dtlcpUio);
    return ret;
}
#endif

static int32_t CreateConfigAndConnection(HITLS_ClientParams *params, HITLS_Config **config, BSL_UIO **uio,
    HITLS_Ctx **ctx)
{
    int ret = HITLS_APP_SUCCESS;

    HITLS_Config *configTmp = NULL;
    BSL_UIO *uioTmp = NULL;
    HITLS_Ctx *ctxTmp = NULL;
    do {
        /* Create TLS configuration */
        configTmp = CreateClientConfig(params);
        if (configTmp == NULL) {
            AppPrintError("client: Failed to create TLS configuration\n");
            ret = HITLS_APP_INVALID_ARG;
            break;
        }
        /* Establish network connection */
        uioTmp = CreateClientConnection(params);
        if (uioTmp == NULL) {
            AppPrintError("client: Failed to establish network connection\n");
            ret = HITLS_APP_ERR_CONNECT;
            break;
        }
        /* Create TLS context */
        ctxTmp = HITLS_New(configTmp);
        if (ctxTmp == NULL) {
            AppPrintError("client: Failed to create TLS context\n");
            ret = HITLS_APP_ERR_CREATE_CTX;
            break;
        }

        if (params->psk != NULL) {
            ret = HITLS_SetUserData(ctxTmp, params);
            if (ret != HITLS_SUCCESS) {
                AppPrintError("client: Failed to set PSK user data: 0x%x\n", ret);
                ret = HITLS_APP_INVALID_ARG;
                break;
            }
        }
        
        /* Associate UIO with TLS context */
        ret = HITLS_SetUio(ctxTmp, uioTmp);
        if (ret != HITLS_SUCCESS) {
            AppPrintError("client: Failed to set UIO: 0x%x\n", ret);
            ret = HITLS_APP_UIO_FAIL;
            break;
        }
        
        /* Perform TLS handshake */
        ret = PerformClientHandshake(ctxTmp, params);
        if (ret != HITLS_APP_SUCCESS) {
            break;
        }
        *config = configTmp;
        *uio = uioTmp;
        *ctx = ctxTmp;
        return HITLS_APP_SUCCESS;
    } while (0);
    CleanupClientResources(ctxTmp, configTmp, uioTmp);
    return ret;
}

int HITLS_ClientMain(int argc, char *argv[])
{
    AppProvider appProvider = {NULL, NULL, NULL};
    HITLS_ClientParams params = {0};
#ifdef HITLS_APP_SM_MODE
    HITLS_APP_SM_Param smParam = {NULL, 0, NULL, NULL, 0, HITLS_APP_SM_STATUS_OPEN};
    AppInitParam initParam = {CRYPT_RAND_SHA256, &appProvider, &smParam};
    params.smParam = &smParam;
#else
    AppInitParam initParam = {CRYPT_RAND_SHA256, &appProvider};
#endif
    HITLS_Config *config = NULL;
    HITLS_Ctx *ctx = NULL;
    BSL_UIO *uio = NULL;
    int ret = HITLS_APP_SUCCESS;

    /* Initialize library */
    /* BSL memory callbacks are already set up in BSL module */
    BSL_ERR_Init();

    /* Initialize print UIO for error and info output */
    ret = AppPrintErrorUioInit(stderr);
    if (ret != HITLS_APP_SUCCESS) {
        AppPrintError("client: Failed to initialize err uio: 0x%x\n", ret);
        AppPrintErrorUioUnInit();
        return HITLS_APP_INIT_FAILED;
    }

    ret = CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL);
    if (ret != CRYPT_SUCCESS) {
        AppPrintError("client: Failed to initialize crypto library: 0x%x\n", ret);
        AppPrintErrorUioUnInit();
        return HITLS_APP_INIT_FAILED;
    }

    HITLS_CertMethodInit();
    HITLS_CryptMethodInit();

    /* Parse command line options */
    ret = ParseClientOptions(argc, argv, &params, &appProvider);
    if (ret != HITLS_APP_SUCCESS) {
        goto cleanup;
    }

    ret = HITLS_APP_Init(&initParam);
    if (ret != HITLS_APP_SUCCESS) {
        AppPrintError("client: Failed to initialize app: 0x%x\n", ret);
        goto cleanup;
    }
#ifdef HITLS_APP_SM_MODE
    if (params.smParam->smTag == 1) {
        ret = SendHeartBeatAndConfirm(&params);
        if (ret != HITLS_APP_SUCCESS) {
            AppPrintError("client: Failed to send heartbeat and confirm failed: 0x%x\n", ret);
            goto cleanup;
        }
    }
#endif
    ret = CreateConfigAndConnection(&params, &config, &uio, &ctx);
    if (ret != HITLS_APP_SUCCESS) {
        AppPrintError("client: Failed to create config and connection: 0x%x\n", ret);
        goto cleanup;
    }

    /* Exit after handshake if requested */
    if (params.prexit) {
        if (!params.quiet) {
            AppPrintInfo("client: Handshake completed, exiting as requested\n");
        }
        ret = HITLS_APP_SUCCESS;
        goto cleanup;
    }

    /* Handle data exchange */
    ret = HandleClientDataExchange(ctx, &params);
    
cleanup:
    CleanupClientResources(ctx, config, uio);
    ClearClientSensitiveData(&params);

    if (!params.quiet && ret == HITLS_APP_SUCCESS) {
        AppPrintInfo("Client completed successfully\n");
    }
    HITLS_APP_Deinit(&initParam, ret);
    /* Cleanup print UIO */
    AppPrintErrorUioUnInit();

    return ret;
}
