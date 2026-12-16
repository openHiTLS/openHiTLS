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
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "app_client.h"
#include "app_errno.h"
#include "app_print.h"
#include "app_provider.h"
#include "app_server.h"
#include "app_tls_common.h"
#include "bsl_asn1.h"
#include "bsl_err.h"
#include "bsl_err_internal.h"
#include "bsl_errno.h"
#include "bsl_list.h"
#include "bsl_sal.h"
#include "bsl_uio.h"
#include "crypt_eal_init.h"
#include "crypt_eal_rand.h"
#include "crypt_errno.h"
#include "hitls.h"
#include "hitls_cert.h"
#include "hitls_cert_init.h"
#include "hitls_config.h"
#include "hitls_crypt_init.h"
#include "hitls_debug.h"
#include "hitls_error.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_crl.h"
#include "hitls_pki_csr.h"
#include "hitls_pki_errno.h"
#include "hitls_pki_x509.h"
#include "hitls_psk.h"
#include "hitls_x509_local.h"
#include "hitls_x509_verify.h"
#ifdef HITLS_PKI_PKCS12_PARSE
#include "hitls_pki_pkcs12.h"
#include "hitls_pkcs12_local.h"
#endif
#if defined(HITLS_CRYPTO_KEY_DECODE_CHAIN) && defined(HITLS_CRYPTO_CODECS) && defined(HITLS_CRYPTO_PROVIDER)
#include "decode_local.h"
#endif
#include "sal_file.h"
#ifdef HITLS_TLS_MTC
#include "bsl_base64.h"
#include "bsl_bytes.h"
#include "crypt_algid.h"
#include "crypt_eal_codecs.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_provider.h"
#include "hitls_pki_mtc.h"
#ifdef HITLS_TLS_FEATURE_SECURITY
#include "hitls_security.h"
#endif
#endif
#include "stub_utils.h"
/* END_HEADER */

#define TLS_AUTH_CA "../testdata/tls/certificate/pem/rsa_sha256/ca.pem"
#define TLS_AUTH_INTER_CA "../testdata/tls/certificate/pem/rsa_sha256/inter.pem"
#define TLS_AUTH_CLIENT_CERT "../testdata/tls/certificate/pem/rsa_sha256/client.pem"
#define TLS_AUTH_CLIENT_KEY "../testdata/tls/certificate/pem/rsa_sha256/client.key.pem"
#define TLS_AUTH_SERVER_CERT "../testdata/tls/certificate/pem/rsa_sha256/server.pem"
#define TLS_AUTH_SERVER_KEY "../testdata/tls/certificate/pem/rsa_sha256/server.key.pem"
#define TLS_AUTH_SERVER_NAME "certificate.testend.com"
#define TLS_AUTH_WRONG_SERVER_NAME "wrong.testend.com"
#define TLS_AUTH_TIMEOUT_MS 5000
#define TLS_AUTH_WAIT_INTERVAL_US 10000
#define TLS_AUTH_IGNORE_CLIENT_RET INT32_MIN
#define TLS_AUTH_BIND_PLACEHOLDER "127.0.0.1:4433"
#define TLCP_AUTH_CA "../testdata/tls/certificate/der/sm2_cert_userid_and_san/ca.der"
#define TLCP_AUTH_INTER_CA "../testdata/tls/certificate/der/sm2_cert_userid_and_san/inter.der"
#define TLCP_AUTH_ENC_CERT "../testdata/tls/certificate/der/sm2_cert_userid_and_san/enc.der"
#define TLCP_AUTH_ENC_KEY "../testdata/tls/certificate/der/sm2_cert_userid_and_san/enc.key.der"
#define TLCP_AUTH_SIGN_CERT "../testdata/tls/certificate/der/sm2_cert_userid_and_san/sign.der"
#define TLCP_AUTH_SIGN_KEY "../testdata/tls/certificate/der/sm2_cert_userid_and_san/sign.key.der"
#define TLCP_AUTH_SERVER_NAME "localhost"
#define TLCP_AUTH_WRONG_SERVER_NAME "wrong.localhost"
#define TLS_PSK_IDENTITY "Client_identity"
#define TLS_PSK_HEX "1a2b3c4d5e6f77889900aabbccddeeff"
#define TLS_PSK_BAD_HEX "00112233445566778899aabbccddeeff"

#if defined(HITLS_CRYPTO_DRBG)
#if defined(HITLS_CRYPTO_DRBG_HASH) && defined(HITLS_CRYPTO_SHA256)
#define UT_APP_TEST_RAND_ALG CRYPT_RAND_SHA256
#elif defined(HITLS_CRYPTO_DRBG_HMAC) && defined(HITLS_CRYPTO_HMAC) && defined(HITLS_CRYPTO_SHA256)
#define UT_APP_TEST_RAND_ALG CRYPT_RAND_HMAC_SHA256
#elif defined(HITLS_CRYPTO_DRBG_CTR) && defined(HITLS_CRYPTO_AES) && defined(HITLS_CRYPTO_CTR)
#define UT_APP_TEST_RAND_ALG CRYPT_RAND_AES256_CTR_DF
#elif defined(HITLS_CRYPTO_DRBG_HASH) && defined(HITLS_CRYPTO_SHA512)
#define UT_APP_TEST_RAND_ALG CRYPT_RAND_SHA512
#elif defined(HITLS_CRYPTO_DRBG_HMAC) && defined(HITLS_CRYPTO_HMAC) && defined(HITLS_CRYPTO_SHA512)
#define UT_APP_TEST_RAND_ALG CRYPT_RAND_HMAC_SHA512
#endif
#endif

#if defined(HITLS_TLS_PROTO_TLS13) && defined(HITLS_BSL_PEM) && defined(HITLS_CRYPTO_RSA) && \
    defined(HITLS_CRYPTO_RSA_SIGN) && defined(HITLS_CRYPTO_RSA_VERIFY) && \
    defined(HITLS_CRYPTO_RSA_EMSA_PSS) && defined(HITLS_CRYPTO_RSA_EMSA_PKCSV15) && \
    defined(HITLS_CRYPTO_SHA256) && defined(UT_APP_TEST_RAND_ALG) && \
    defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_TLS_FEATURE_CERT_MODE_VERIFY_PEER)
#define UT_APP_TLS13_RSA_PEM_DEPS 1
#endif

#if defined(HITLS_TLS_MTC) && defined(HITLS_TLS_PROTO_TLS13) && defined(HITLS_CRYPTO_SHA256) && \
    defined(UT_APP_TEST_RAND_ALG) && defined(HITLS_CRYPTO_PROVIDER)
#define UT_APP_MTC_SUBTREE_JSON_DEPS 1
#endif

#if defined(UT_APP_MTC_SUBTREE_JSON_DEPS) && defined(HITLS_BSL_PEM) && defined(HITLS_CRYPTO_ECDSA) && \
    defined(HITLS_CRYPTO_CURVE_NISTP256) && defined(HITLS_CRYPTO_KEY_DECODE) && \
    defined(HITLS_TLS_FEATURE_CERT_MODE_VERIFY_PEER) && defined(HITLS_TLS_FEATURE_CERT_MODE_CLIENT_VERIFY)
#define UT_APP_MTC_P256_PEM_DEPS 1
#endif

#if defined(UT_APP_MTC_P256_PEM_DEPS) && defined(HITLS_CRYPTO_ED25519) && \
    defined(UT_APP_TLS13_RSA_PEM_DEPS) && defined(HITLS_CRYPTO_CURVE_NISTP384) && \
    defined(HITLS_CRYPTO_KEY_ENCODE) && defined(HITLS_TLS_CONFIG_CERT_LOAD_FILE)
#define UT_APP_MTC_CLIENT_TRUST_DEPS 1
#endif

#if defined(UT_APP_MTC_CLIENT_TRUST_DEPS) && defined(HITLS_CRYPTO_KEY_EPKI) && \
    defined(HITLS_CRYPTO_PBKDF2) && defined(HITLS_CRYPTO_AES) && defined(HITLS_CRYPTO_CBC) && \
    defined(HITLS_CRYPTO_HMAC) && defined(HITLS_CRYPTO_SHA1)
#define UT_APP_MTC_ENC_KEY_DEPS 1
#endif

#if defined(HITLS_TLS_FEATURE_INDICATOR) && \
    (defined(UT_APP_TLS13_RSA_PEM_DEPS) || defined(UT_APP_MTC_P256_PEM_DEPS))
#define UT_APP_SERVER_MSG_CB_DEPS 1
#endif

#if defined(HITLS_PKI_X509_VFY) && defined(HITLS_PKI_X509_CRT_PARSE) && \
    defined(HITLS_PKI_X509_CSR_PARSE) && defined(HITLS_PKI_X509_CRL_PARSE) && \
    defined(HITLS_TLS_PROTO_TLS13) && defined(HITLS_BSL_PEM) && defined(HITLS_CRYPTO_RSA) && \
    defined(HITLS_CRYPTO_ED25519) && defined(HITLS_CRYPTO_SHA256) && defined(UT_APP_TEST_RAND_ALG)
#define UT_APP_PKI_ERR_STACK_DEPS 1
#endif

#if defined(UT_APP_SERVER_MSG_CB_DEPS) || defined(UT_APP_MTC_P256_PEM_DEPS) || \
    defined(UT_APP_MTC_SUBTREE_JSON_DEPS) || defined(UT_APP_PKI_ERR_STACK_DEPS)
static void AppInitTestRand(void)
{
#ifdef HITLS_CRYPTO_PROVIDER
    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, UT_APP_TEST_RAND_ALG, "provider=default", NULL, 0, NULL);
#else
    (void)CRYPT_EAL_RandInit(UT_APP_TEST_RAND_ALG, NULL, NULL, NULL, 0);
#endif
}
#endif

STUB_DEFINE_RET2(int, CreateTCPListenSocket, APP_NetworkAddr *, int);
STUB_DEFINE_RET2(HITLS_Config *, CreateProtocolConfig, APP_ProtocolType, AppProvider *);
STUB_DEFINE_RET1(struct hostent *, gethostbyname, const char *);
STUB_DEFINE_RET1(int32_t, HITLS_Accept, HITLS_Ctx *);
#ifdef UT_APP_SERVER_MSG_CB_DEPS
STUB_DEFINE_RET2(int32_t, HITLS_CFG_SetMsgCb, HITLS_Config *, HITLS_MsgCb);

static uint32_t g_msgCbSetCount = 0;
static HITLS_MsgCb g_lastMsgCbSet = NULL;
static bool g_msgCbRealCallOk = false;

static int32_t STUB_RecordSetMsgCb(HITLS_Config *config, HITLS_MsgCb callback)
{
    g_msgCbSetCount++;
    g_lastMsgCbSet = callback;
    real_HITLS_CFG_SetMsgCb_func_t realFunc = get_real_HITLS_CFG_SetMsgCb();
    if (realFunc == NULL) {
        g_msgCbRealCallOk = false;
        return HITLS_INTERNAL_EXCEPTION;
    }
    int32_t ret = realFunc(config, callback);
    g_msgCbRealCallOk = (ret == HITLS_SUCCESS);
    return ret;
}
#endif

static int g_serverReadyFd = -1;
static bool g_serverHandshakeObserved = false;
static bool g_serverHandshakeSucceeded = false;
static bool g_configurePskServer = false;
static const uint8_t g_defaultPsk[] = {
    0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x77, 0x88,
    0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
};
static const char *g_expectedPskIdentity = TLS_PSK_IDENTITY;
static const uint8_t *g_expectedPsk = g_defaultPsk;
static uint32_t g_expectedPskLen = sizeof(g_defaultPsk);

static void ResetExpectedPsk(void)
{
    g_expectedPskIdentity = TLS_PSK_IDENTITY;
    g_expectedPsk = g_defaultPsk;
    g_expectedPskLen = sizeof(g_defaultPsk);
}

static uint32_t TestPskServerCallback(HITLS_Ctx *ctx, const uint8_t *identity, uint8_t *psk,
    uint32_t maxPskLen)
{
    (void)ctx;
    if (identity == NULL || strcmp((const char *)identity, g_expectedPskIdentity) != 0 ||
        g_expectedPskLen > maxPskLen) {
        return 0;
    }
    (void)memcpy(psk, g_expectedPsk, g_expectedPskLen);
    return g_expectedPskLen;
}

static HITLS_Config *STUB_CreatePskProtocolConfig(APP_ProtocolType protocol, AppProvider *provider)
{
    real_CreateProtocolConfig_func_t realFunc = get_real_CreateProtocolConfig();
    if (realFunc == NULL) {
        return NULL;
    }
    HITLS_Config *config = realFunc(protocol, provider);
    if (config == NULL) {
        return NULL;
    }
    if (HITLS_CFG_SetPskServerCallback(config, TestPskServerCallback) != HITLS_SUCCESS) {
        HITLS_CFG_FreeConfig(config);
        return NULL;
    }
    return config;
}

static int STUB_CreateTCPListenSocket(APP_NetworkAddr *addr, int backlog)
{
    real_CreateTCPListenSocket_func_t realFunc = get_real_CreateTCPListenSocket();
    if (realFunc == NULL || addr == NULL) {
        return -1;
    }

    if (g_serverReadyFd >= 0) {
        addr->port = 0;
    }
    int listenFd = realFunc(addr, backlog);
    if (listenFd >= 0 && g_serverReadyFd >= 0) {
        struct sockaddr_in boundAddr = {0};
        socklen_t boundAddrLen = sizeof(boundAddr);
        int32_t boundPort = -1;
        if (getsockname(listenFd, (struct sockaddr *)&boundAddr, &boundAddrLen) == 0) {
            boundPort = (int32_t)ntohs(boundAddr.sin_port);
        }
        (void)write(g_serverReadyFd, &boundPort, sizeof(boundPort));
        (void)close(g_serverReadyFd);
        g_serverReadyFd = -1;
    }
    return listenFd;
}

static struct hostent *STUB_GetHostByName(const char *name)
{
    static char loopback[] = {127, 0, 0, 1};
    static char *addressList[] = {loopback, NULL};
    static struct hostent host = {
        .h_name = (char *)TLS_AUTH_SERVER_NAME,
        .h_aliases = NULL,
        .h_addrtype = AF_INET,
        .h_length = (int)sizeof(loopback),
        .h_addr_list = addressList,
    };

    if (name == NULL || (strcmp(name, TLS_AUTH_SERVER_NAME) != 0 &&
        strcmp(name, TLS_AUTH_WRONG_SERVER_NAME) != 0 &&
        strcmp(name, TLCP_AUTH_SERVER_NAME) != 0 &&
        strcmp(name, TLCP_AUTH_WRONG_SERVER_NAME) != 0)) {
        return NULL;
    }
    return &host;
}

static int32_t STUB_RecordHITLSAccept(HITLS_Ctx *ctx)
{
    real_HITLS_Accept_func_t realFunc = get_real_HITLS_Accept();
    if (realFunc == NULL) {
        return HITLS_APP_ERR_HANDSHAKE;
    }

    int32_t ret = realFunc(ctx);
    if (ret == HITLS_SUCCESS) {
        g_serverHandshakeObserved = true;
        g_serverHandshakeSucceeded = true;
    } else if (ret != HITLS_REC_NORMAL_RECV_BUF_EMPTY && ret != HITLS_REC_NORMAL_IO_BUSY) {
        g_serverHandshakeObserved = true;
        g_serverHandshakeSucceeded = false;
    }
    return ret;
}

static bool WaitForServerReady(int fd, int32_t *boundPort)
{
    if (boundPort == NULL) {
        return false;
    }
    struct pollfd pollFd = {
        .fd = fd,
        .events = POLLIN,
    };
    int ret;
    do {
        ret = poll(&pollFd, 1, TLS_AUTH_TIMEOUT_MS);
    } while (ret < 0 && errno == EINTR);
    if (ret != 1 || (pollFd.revents & POLLIN) == 0) {
        return false;
    }

    ssize_t readLen;
    do {
        readLen = read(fd, boundPort, sizeof(*boundPort));
    } while (readLen < 0 && errno == EINTR);
    return readLen == sizeof(*boundPort) && *boundPort > 0 && *boundPort <= UINT16_MAX;
}

static bool WaitForServerExit(pid_t pid, int *status)
{
    int waitCount = TLS_AUTH_TIMEOUT_MS * 1000 / TLS_AUTH_WAIT_INTERVAL_US;
    while (waitCount-- > 0) {
        pid_t ret = waitpid(pid, status, WNOHANG);
        if (ret == pid) {
            return true;
        }
        if (ret < 0 && errno != EINTR) {
            return false;
        }
        (void)usleep(TLS_AUTH_WAIT_INTERVAL_US);
    }
    return false;
}

static void StopServer(pid_t pid)
{
    if (pid <= 0) {
        return;
    }

    int status = 0;
    pid_t ret = waitpid(pid, &status, WNOHANG);
    if (ret == pid || (ret < 0 && errno == ECHILD)) {
        return;
    }

    (void)kill(pid, SIGTERM);
    if (WaitForServerExit(pid, &status)) {
        return;
    }
    (void)kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
}

static int RunServer(int argc, char **argv)
{
    if (APP_Create_LibCtx() == NULL) {
        return HITLS_APP_INIT_FAILED;
    }
    int ret = HITLS_ServerMain(argc, argv);
    HITLS_APP_FreeLibCtx();
    return ret;
}

static int RunClient(int argc, char **argv)
{
    if (APP_Create_LibCtx() == NULL) {
        return HITLS_APP_INIT_FAILED;
    }
    int ret = HITLS_ClientMain(argc, argv);
    HITLS_APP_FreeLibCtx();
    return ret;
}

static bool RunHandshakeProcesses(char **serverArgv, size_t serverArgc, char **clientArgv, int clientArgc,
    char *clientPort, size_t clientPortSize, int expectedClientRet, bool expectServerHandshakeSuccess)
{
    int readyPipe[2];
    if (pipe(readyPipe) != 0) {
        return false;
    }

    pid_t serverPid = fork();
    if (serverPid < 0) {
        (void)close(readyPipe[0]);
        (void)close(readyPipe[1]);
        return false;
    }
    if (serverPid == 0) {
        (void)close(readyPipe[0]);
        g_serverReadyFd = readyPipe[1];
        g_serverHandshakeObserved = false;
        g_serverHandshakeSucceeded = false;
        STUB_REPLACE(CreateTCPListenSocket, STUB_CreateTCPListenSocket);
        STUB_REPLACE(HITLS_Accept, STUB_RecordHITLSAccept);
        if (g_configurePskServer) {
            STUB_REPLACE(CreateProtocolConfig, STUB_CreatePskProtocolConfig);
        }
        int ret = RunServer((int)serverArgc, serverArgv);
        if (g_serverReadyFd >= 0) {
            (void)close(g_serverReadyFd);
        }
        bool serverResultMatches = g_serverHandshakeObserved &&
            g_serverHandshakeSucceeded == expectServerHandshakeSuccess;
        _exit(ret == HITLS_APP_SUCCESS && serverResultMatches ? EXIT_SUCCESS : EXIT_FAILURE);
    }

    (void)close(readyPipe[1]);
    int32_t boundPort = -1;
    if (!WaitForServerReady(readyPipe[0], &boundPort)) {
        (void)close(readyPipe[0]);
        StopServer(serverPid);
        return false;
    }
    (void)close(readyPipe[0]);
    int portLen = snprintf(clientPort, clientPortSize, "%d", boundPort);
    if (portLen < 0 || (size_t)portLen >= clientPortSize) {
        StopServer(serverPid);
        return false;
    }

    void (*oldSigpipeHandler)(int) = signal(SIGPIPE, SIG_IGN);
    STUB_REPLACE(gethostbyname, STUB_GetHostByName);
    int clientRet = RunClient(clientArgc, clientArgv);
    STUB_RESTORE(gethostbyname);
    if (oldSigpipeHandler != SIG_ERR) {
        (void)signal(SIGPIPE, oldSigpipeHandler);
    }

    int serverStatus = 0;
    bool serverExited = WaitForServerExit(serverPid, &serverStatus);
    if (!serverExited) {
        StopServer(serverPid);
    }
    bool clientResultMatches = expectedClientRet == TLS_AUTH_IGNORE_CLIENT_RET || clientRet == expectedClientRet;
    return clientResultMatches && serverExited &&
        WIFEXITED(serverStatus) && WEXITSTATUS(serverStatus) == EXIT_SUCCESS;
}

static bool RunPskHandshake(const char *protocol, const char *cipher, const char *clientIdentity,
    const char *clientPsk, int expectedClientRet, bool expectServerHandshakeSuccess)
{
    if (get_real_CreateTCPListenSocket() == NULL || get_real_CreateProtocolConfig() == NULL) {
        return false;
    }

    char portString[8] = {0};
    char *serverArgv[] = {
        "s_server", "-accept", TLS_AUTH_BIND_PLACEHOLDER, (char *)protocol,
        "-cipher", (char *)cipher, "-noverify", "-accept_once", "-quiet",
    };
    char *clientArgv[] = {
        "s_client", "-host", TLS_AUTH_SERVER_NAME, "-port", portString, (char *)protocol,
        "-cipher", (char *)cipher,
        "-psk_identity", (char *)clientIdentity, "-psk", (char *)clientPsk,
        "-noverify", "-prexit", "-quiet",
    };

    g_configurePskServer = true;
    bool result = RunHandshakeProcesses(serverArgv, sizeof(serverArgv) / sizeof(serverArgv[0]),
        clientArgv, sizeof(clientArgv) / sizeof(clientArgv[0]), portString, sizeof(portString),
        expectedClientRet, expectServerHandshakeSuccess);
    g_configurePskServer = false;
    return result;
}

static bool RunTlsHandshake(const char *protocol, const char *cipher, const char *serverName,
    bool provideClientCert, int expectedClientRet, bool expectServerHandshakeSuccess)
{
    if (get_real_CreateTCPListenSocket() == NULL) {
        return false;
    }

    char portString[8] = {0};

    char *serverArgv[] = {
        "s_server", "-accept", TLS_AUTH_BIND_PLACEHOLDER, (char *)protocol,
        "-cipher", (char *)cipher,
        "-CAfile", TLS_AUTH_CA, "-chainCAfile", TLS_AUTH_INTER_CA,
        "-cert", TLS_AUTH_SERVER_CERT, "-key", TLS_AUTH_SERVER_KEY,
        "-accept_once", "-quiet",
    };
    char *clientArgv[18];
    int clientArgc = 0;
    clientArgv[clientArgc++] = "s_client";
    clientArgv[clientArgc++] = "-host";
    clientArgv[clientArgc++] = (char *)serverName;
    clientArgv[clientArgc++] = "-port";
    clientArgv[clientArgc++] = portString;
    clientArgv[clientArgc++] = (char *)protocol;
    clientArgv[clientArgc++] = "-cipher";
    clientArgv[clientArgc++] = (char *)cipher;
    clientArgv[clientArgc++] = "-CAfile";
    clientArgv[clientArgc++] = TLS_AUTH_CA;
    clientArgv[clientArgc++] = "-chainCAfile";
    clientArgv[clientArgc++] = TLS_AUTH_INTER_CA;
    if (provideClientCert) {
        clientArgv[clientArgc++] = "-cert";
        clientArgv[clientArgc++] = TLS_AUTH_CLIENT_CERT;
        clientArgv[clientArgc++] = "-key";
        clientArgv[clientArgc++] = TLS_AUTH_CLIENT_KEY;
    }
    clientArgv[clientArgc++] = "-prexit";
    clientArgv[clientArgc++] = "-quiet";

    return RunHandshakeProcesses(serverArgv, sizeof(serverArgv) / sizeof(serverArgv[0]),
        clientArgv, clientArgc, portString, sizeof(portString), expectedClientRet, expectServerHandshakeSuccess);
}

static bool RunTlcpHandshake(const char *cipher, const char *serverName, bool provideClientCert,
    int expectedClientRet, bool expectServerHandshakeSuccess)
{
    if (get_real_CreateTCPListenSocket() == NULL) {
        return false;
    }

    char portString[8] = {0};

    char *serverArgv[] = {
        "s_server", "-accept", TLS_AUTH_BIND_PLACEHOLDER, "-tlcp", "-cipher", (char *)cipher,
        "-CAfile", TLCP_AUTH_CA, "-chainCAfile", TLCP_AUTH_INTER_CA,
        "-tlcp_enc_cert", TLCP_AUTH_ENC_CERT, "-tlcp_enc_key", TLCP_AUTH_ENC_KEY,
        "-tlcp_sign_cert", TLCP_AUTH_SIGN_CERT, "-tlcp_sign_key", TLCP_AUTH_SIGN_KEY,
        "-certform", "DER", "-keyform", "DER", "-accept_once", "-quiet",
    };
    char *clientArgv[26];
    int clientArgc = 0;
    clientArgv[clientArgc++] = "s_client";
    clientArgv[clientArgc++] = "-host";
    clientArgv[clientArgc++] = (char *)serverName;
    clientArgv[clientArgc++] = "-port";
    clientArgv[clientArgc++] = portString;
    clientArgv[clientArgc++] = "-tlcp";
    clientArgv[clientArgc++] = "-cipher";
    clientArgv[clientArgc++] = (char *)cipher;
    clientArgv[clientArgc++] = "-CAfile";
    clientArgv[clientArgc++] = TLCP_AUTH_CA;
    clientArgv[clientArgc++] = "-chainCAfile";
    clientArgv[clientArgc++] = TLCP_AUTH_INTER_CA;
    if (provideClientCert) {
        clientArgv[clientArgc++] = "-tlcp_enc_cert";
        clientArgv[clientArgc++] = TLCP_AUTH_ENC_CERT;
        clientArgv[clientArgc++] = "-tlcp_enc_key";
        clientArgv[clientArgc++] = TLCP_AUTH_ENC_KEY;
        clientArgv[clientArgc++] = "-tlcp_sign_cert";
        clientArgv[clientArgc++] = TLCP_AUTH_SIGN_CERT;
        clientArgv[clientArgc++] = "-tlcp_sign_key";
        clientArgv[clientArgc++] = TLCP_AUTH_SIGN_KEY;
    }
    clientArgv[clientArgc++] = "-certform";
    clientArgv[clientArgc++] = "DER";
    clientArgv[clientArgc++] = "-keyform";
    clientArgv[clientArgc++] = "DER";
    clientArgv[clientArgc++] = "-prexit";
    clientArgv[clientArgc++] = "-quiet";

    return RunHandshakeProcesses(serverArgv, sizeof(serverArgv) / sizeof(serverArgv[0]),
        clientArgv, clientArgc, portString, sizeof(portString), expectedClientRet, expectServerHandshakeSuccess);
}

/**
 * @test UT_HITLS_APP_TlsMutualAuth_TC001
 * @spec  -
 * @title Test a successful TLS mutual-authentication handshake between s_server and s_client
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlsMutualAuth_TC001(char *protocol, char *cipher)
{
    ASSERT_TRUE(RunTlsHandshake(protocol, cipher, TLS_AUTH_SERVER_NAME,
        true, HITLS_APP_SUCCESS, true));

EXIT:
    STUB_RESTORE(gethostbyname);
    return;
}
/* END_CASE */

/**
 * @test UT_HITLS_APP_TlsMutualAuth_TC002
 * @spec  -
 * @title Test that the server rejects a TLS client without a certificate
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlsMutualAuth_TC002(char *protocol, char *cipher)
{
    /* A TLS 1.3 client may finish -prexit before receiving the server's rejection alert. */
    ASSERT_TRUE(RunTlsHandshake(protocol, cipher, TLS_AUTH_SERVER_NAME,
        false, TLS_AUTH_IGNORE_CLIENT_RET, false));

EXIT:
    STUB_RESTORE(gethostbyname);
    return;
}
/* END_CASE */

/**
 * @test UT_HITLS_APP_TlsMutualAuth_TC003
 * @spec  -
 * @title Test that the client rejects a server certificate with a mismatched hostname
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlsMutualAuth_TC003(char *protocol, char *cipher)
{
    ASSERT_TRUE(RunTlsHandshake(protocol, cipher, TLS_AUTH_WRONG_SERVER_NAME,
        true, HITLS_APP_ERR_HANDSHAKE, false));

EXIT:
    STUB_RESTORE(gethostbyname);
    return;
}
/* END_CASE */

/**
 * @test UT_HITLS_APP_TlcpMutualAuth_TC001
 * @spec  -
 * @title Test a successful TLCP mutual-authentication handshake with SM2 certificates
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlcpMutualAuth_TC001(char *cipher)
{
    ASSERT_TRUE(RunTlcpHandshake(cipher, TLCP_AUTH_SERVER_NAME,
        true, HITLS_APP_SUCCESS, true));

EXIT:
    STUB_RESTORE(gethostbyname);
    return;
}
/* END_CASE */

/**
 * @test UT_HITLS_APP_TlcpMutualAuth_TC002
 * @spec  -
 * @title Test that a TLCP server rejects a client without SM2 certificates
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlcpMutualAuth_TC002(char *cipher)
{
    ASSERT_TRUE(RunTlcpHandshake(cipher, TLCP_AUTH_SERVER_NAME,
        false, TLS_AUTH_IGNORE_CLIENT_RET, false));

EXIT:
    STUB_RESTORE(gethostbyname);
    return;
}
/* END_CASE */

/**
 * @test UT_HITLS_APP_TlcpMutualAuth_TC003
 * @spec  -
 * @title Test that a TLCP client rejects an SM2 server certificate with a mismatched hostname
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlcpMutualAuth_TC003(char *cipher)
{
    ASSERT_TRUE(RunTlcpHandshake(cipher, TLCP_AUTH_WRONG_SERVER_NAME,
        true, HITLS_APP_ERR_HANDSHAKE, false));

EXIT:
    STUB_RESTORE(gethostbyname);
    return;
}
/* END_CASE */

/**
 * @test UT_HITLS_APP_TlsPsk_TC001
 * @spec  -
 * @title Test successful TLS 1.2 and TLS 1.3 PSK handshakes
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlsPsk_TC001(char *protocol, char *cipher)
{
    ASSERT_TRUE(RunPskHandshake(protocol, cipher, TLS_PSK_IDENTITY, TLS_PSK_HEX, HITLS_APP_SUCCESS, true));

EXIT:
    g_configurePskServer = false;
    STUB_RESTORE(gethostbyname);
    return;
}
/* END_CASE */

/**
 * @test UT_HITLS_APP_TlsPsk_TC002
 * @spec  -
 * @title Test that TLS 1.2 and TLS 1.3 reject an incorrect PSK
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlsPsk_TC002(char *protocol, char *cipher)
{
    ASSERT_TRUE(RunPskHandshake(protocol, cipher, TLS_PSK_IDENTITY, TLS_PSK_BAD_HEX,
        HITLS_APP_ERR_HANDSHAKE, false));

EXIT:
    g_configurePskServer = false;
    STUB_RESTORE(gethostbyname);
    return;
}
/* END_CASE */

/**
 * @test UT_HITLS_APP_TlsPskOption_TC001
 * @spec  -
 * @title Test that s_client rejects malformed hexadecimal PSKs
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlsPskOption_TC001(char *psk)
{
    char *argv[] = {"s_client", "-host", "127.0.0.1", "-psk", psk, "-prexit", "-quiet"};
    ASSERT_EQ(RunClient((int)(sizeof(argv) / sizeof(argv[0])), argv), HITLS_APP_OPT_VALUE_INVALID);

EXIT:
    return;
}
/* END_CASE */

/**
 * @test UT_HITLS_APP_TlsPskOption_TC002
 * @spec  -
 * @title Test invalid PSK identity length boundaries
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlsPskOption_TC002(void)
{
    char tooLongIdentity[HS_PSK_IDENTITY_MAX_LEN + 1] = {0};
    (void)memset(tooLongIdentity, 'a', sizeof(tooLongIdentity) - 1);
    char *emptyArgv[] = {
        "s_client", "-host", "127.0.0.1", "-psk_identity", "", "-psk", TLS_PSK_HEX, "-prexit", "-quiet"
    };
    char *tooLongArgv[] = {
        "s_client", "-host", "127.0.0.1", "-psk_identity", tooLongIdentity,
        "-psk", TLS_PSK_HEX, "-prexit", "-quiet"
    };
    ASSERT_EQ(RunClient((int)(sizeof(emptyArgv) / sizeof(emptyArgv[0])), emptyArgv),
        HITLS_APP_OPT_VALUE_INVALID);
    ASSERT_EQ(RunClient((int)(sizeof(tooLongArgv) / sizeof(tooLongArgv[0])), tooLongArgv),
        HITLS_APP_OPT_VALUE_INVALID);

EXIT:
    return;
}
/* END_CASE */

/**
 * @test UT_HITLS_APP_TlsPskOption_TC003
 * @spec  -
 * @title Test valid PSK identity length boundaries
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlsPskOption_TC003(void)
{
    char minIdentity[] = "a";
    char maxIdentity[HS_PSK_IDENTITY_MAX_LEN] = {0};
    (void)memset(maxIdentity, 'a', sizeof(maxIdentity) - 1);

    g_expectedPskIdentity = minIdentity;
    ASSERT_TRUE(RunPskHandshake("-tls1_2", "HITLS_PSK_WITH_AES_128_GCM_SHA256", minIdentity,
        TLS_PSK_HEX, HITLS_APP_SUCCESS, true));
    g_expectedPskIdentity = maxIdentity;
    ASSERT_TRUE(RunPskHandshake("-tls1_2", "HITLS_PSK_WITH_AES_128_GCM_SHA256", maxIdentity,
        TLS_PSK_HEX, HITLS_APP_SUCCESS, true));

EXIT:
    ResetExpectedPsk();
    g_configurePskServer = false;
    STUB_RESTORE(gethostbyname);
    return;
}
/* END_CASE */

/**
 * @test UT_HITLS_APP_TlsPskOption_TC004
 * @spec  -
 * @title Test invalid PSK length boundaries
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlsPskOption_TC004(void)
{
    char tooLongPsk[HS_PSK_MAX_LEN * 2 + 3] = {0};
    (void)memset(tooLongPsk, 'a', sizeof(tooLongPsk) - 1);
    char *emptyArgv[] = {
        "s_client", "-host", "127.0.0.1", "-psk", "", "-prexit", "-quiet"
    };
    char *tooLongArgv[] = {
        "s_client", "-host", "127.0.0.1", "-psk", tooLongPsk, "-prexit", "-quiet"
    };
    ASSERT_EQ(RunClient((int)(sizeof(emptyArgv) / sizeof(emptyArgv[0])), emptyArgv),
        HITLS_APP_OPT_VALUE_INVALID);
    ASSERT_EQ(RunClient((int)(sizeof(tooLongArgv) / sizeof(tooLongArgv[0])), tooLongArgv),
        HITLS_APP_OPT_VALUE_INVALID);

EXIT:
    return;
}
/* END_CASE */

/**
 * @test UT_HITLS_APP_TlsPskOption_TC005
 * @spec  -
 * @title Test valid PSK length boundaries
 */
/* BEGIN_CASE */
void UT_HITLS_APP_TlsPskOption_TC005(void)
{
    static const uint8_t minPsk[] = {0};
    uint8_t maxPsk[HS_PSK_MAX_LEN];
    char maxPskHex[HS_PSK_MAX_LEN * 2 + 1] = {0};
    (void)memset(maxPsk, 0xaa, sizeof(maxPsk));
    (void)memset(maxPskHex, 'a', sizeof(maxPskHex) - 1);

    g_expectedPsk = minPsk;
    g_expectedPskLen = sizeof(minPsk);
    ASSERT_TRUE(RunPskHandshake("-tls1_3", "HITLS_AES_128_GCM_SHA256", TLS_PSK_IDENTITY,
        "00", HITLS_APP_SUCCESS, true));
    g_expectedPsk = maxPsk;
    g_expectedPskLen = sizeof(maxPsk);
    ASSERT_TRUE(RunPskHandshake("-tls1_3", "HITLS_AES_128_GCM_SHA256", TLS_PSK_IDENTITY,
        maxPskHex, HITLS_APP_SUCCESS, true));

EXIT:
    ResetExpectedPsk();
    g_configurePskServer = false;
    STUB_RESTORE(gethostbyname);
    return;
}
/* END_CASE */

#ifdef UT_APP_MTC_P256_PEM_DEPS
static uint32_t AppMtcBuildPropsWire(const uint8_t *anchor, uint32_t anchorLen,
    const uint8_t *pat, uint32_t patLen, bool forceEmptyPat, uint8_t *out, uint32_t cap)
{
    uint32_t prop0Len = 4u + anchorLen;
    uint32_t prop1Len = (pat != NULL || forceEmptyPat) ? (4u + 2u + 1u + patLen) : 0u;
    uint32_t bodyLen = prop0Len + prop1Len;
    if (2u + bodyLen > cap || patLen > 255u) {
        return 0u;
    }
    uint32_t off = 0u;
    BSL_Uint16ToByte((uint16_t)bodyLen, &out[off]);
    off += 2u;
    BSL_Uint16ToByte(0u, &out[off]);
    BSL_Uint16ToByte((uint16_t)anchorLen, &out[off + 2u]);
    (void)memcpy(&out[off + 4u], anchor, anchorLen);
    off += prop0Len;
    if (prop1Len > 0u) {
        BSL_Uint16ToByte(1u, &out[off]);
        BSL_Uint16ToByte((uint16_t)(2u + 1u + patLen), &out[off + 2u]);
        BSL_Uint16ToByte((uint16_t)(1u + patLen), &out[off + 4u]);
        out[off + 6u] = (uint8_t)patLen;
        if (patLen > 0u && pat != NULL) {
            (void)memcpy(&out[off + 7u], pat, patLen);
        }
        off += prop1Len;
    }
    return off;
}

static bool AppMtcWrapPemWithProps(const uint8_t *certOnlyPem, uint32_t certOnlyPemLen,
    const uint8_t *propsWire, uint32_t propsWireLen, uint8_t **outBuf, uint32_t *outLen)
{
    static const char kHdr[] = "-----BEGIN CERTIFICATE PROPERTIES-----\n";
    static const char kFtr[] = "\n-----END CERTIFICATE PROPERTIES-----\n";
    uint32_t b64Cap = ((propsWireLen + 2u) / 3u) * 4u + 16u;
    char *b64 = (char *)BSL_SAL_Malloc(b64Cap);
    if (b64 == NULL) {
        return false;
    }
    uint32_t b64Len = b64Cap;
    if (BSL_BASE64_Encode(propsWire, propsWireLen, b64, &b64Len) != BSL_SUCCESS) {
        BSL_SAL_FREE(b64);
        return false;
    }
    uint32_t hdrLen = (uint32_t)strlen(kHdr);
    uint32_t ftrLen = (uint32_t)strlen(kFtr);
    uint32_t totalLen = hdrLen + b64Len + ftrLen + certOnlyPemLen;
    uint8_t *buf = (uint8_t *)BSL_SAL_Malloc(totalLen + 1u);
    if (buf == NULL) {
        BSL_SAL_FREE(b64);
        return false;
    }
    uint32_t off = 0u;
    (void)memcpy(buf + off, kHdr, hdrLen);
    off += hdrLen;
    (void)memcpy(buf + off, b64, b64Len);
    off += b64Len;
    (void)memcpy(buf + off, kFtr, ftrLen);
    off += ftrLen;
    (void)memcpy(buf + off, certOnlyPem, certOnlyPemLen);
    off += certOnlyPemLen;
    buf[off] = '\0';
    BSL_SAL_FREE(b64);
    *outBuf = buf;
    *outLen = off;
    return true;
}

static void AppMtcBytesToHex(const uint8_t *src, uint32_t len, char *out)
{
    static const char kHex[] = "0123456789abcdef";
    for (uint32_t i = 0; i < len; i++) {
        out[i * 2u] = kHex[(src[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = kHex[src[i] & 0x0Fu];
    }
    out[len * 2u] = '\0';
}
#endif /* UT_APP_MTC_P256_PEM_DEPS */

/**
 * @test   UT_HITLS_APP_MtcThreeEntryConsistency_TC001
 * @spec   PR 1994 C10 / C23 / T3.5
 * @title  Verify identical MTC rule acceptance/rejection across PEM, CLI configuration entry, and public API.
 * @precon HITLS_TLS_MTC enabled.
 * @brief  1. Construct shared valid rules (short landmark pattern and exact 255-byte pattern) and invalid rules
 *            (bad range, TAI draft-08 Appendix B.1 4 invalid patterns, wrong mode/CA/logNumber, non-canonical OID,
 *            empty pattern, 33-byte anchor ID, and 256-byte pattern).
 *         2. Invoke the CLI server configuration function (ConfigureMtcServer, excluding CLI argv parsing) alongside
 *            PEM buffer loading (HITLS_CFG_LoadMtcCertAndKeyBuffer) and public API (HITLS_CFG_SetMtcCertAndKey and
 *            HITLS_SetMtcCertAndKey) on the same rules.
 * @expect All three configuration entries agree on every valid and invalid rule (matching HITLS_MTC_ERR_* codes for
 *         all wire-representable vectors, and rejecting empty/overlong hex inputs consistently).
 */
/* BEGIN_CASE */
void UT_HITLS_APP_MtcThreeEntryConsistency_TC001(void)
{
#ifndef UT_APP_MTC_P256_PEM_DEPS
    SKIP_TEST();
#else
    static const char kLmCertPath[] = "../testdata/cert/mtc/landmark_mtc.pem";
    static const char kMtcKeyPath[] = "../testdata/cert/mtc/mtc_server.key";

    HITLS_Config *cliCfg = NULL;
    HITLS_Config *pemCfg = NULL;
    HITLS_Config *apiCfg = NULL;
    HITLS_Ctx *apiCtx = NULL;
    HITLS_X509_Cert *lmCert = NULL;
    CRYPT_EAL_PkeyCtx *mtcKey = NULL;
    uint8_t *lmPemRaw = NULL;
    uint32_t lmPemRawLen = 0u;
    uint8_t *keyRaw = NULL;
    uint32_t keyRawLen = 0u;
    char *lmPemStr = NULL;
    uint8_t *certOnlyPem = NULL;
    uint32_t certOnlyPemLen = 0u;
    uint8_t *mutPem = NULL;
    uint32_t mutPemLen = 0u;
    bool appCtxCreated = false;

    ASSERT_TRUE(APP_Create_LibCtx() != NULL);
    appCtxCreated = true;
    ASSERT_EQ(AppPrintErrorUioInit(stderr), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_CertMethodInit(), HITLS_SUCCESS);
    HITLS_CryptMethodInit();
    AppInitTestRand();

    cliCfg = HITLS_CFG_NewTLS13Config();
    pemCfg = HITLS_CFG_NewTLS13Config();
    apiCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(cliCfg != NULL && pemCfg != NULL && apiCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cliCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(pemCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(apiCfg, true), HITLS_SUCCESS);
    apiCtx = HITLS_New(apiCfg);
    ASSERT_TRUE(apiCtx != NULL);

    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, kLmCertPath, &lmCert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_PEM, CRYPT_PRIKEY_ECC, kMtcKeyPath, NULL, 0, &mtcKey),
        CRYPT_SUCCESS);
    ASSERT_EQ(BSL_SAL_ReadFile(kLmCertPath, &lmPemRaw, &lmPemRawLen), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ReadFile(kMtcKeyPath, &keyRaw, &keyRawLen), BSL_SUCCESS);

    lmPemStr = (char *)BSL_SAL_Malloc(lmPemRawLen + 1u);
    ASSERT_TRUE(lmPemStr != NULL);
    (void)memcpy(lmPemStr, lmPemRaw, lmPemRawLen);
    lmPemStr[lmPemRawLen] = '\0';
    const char *certBeg = strstr(lmPemStr, "-----BEGIN CERTIFICATE-----");
    const char *certEnd = strstr(lmPemStr, "-----END CERTIFICATE-----");
    ASSERT_TRUE(certBeg != NULL && certEnd != NULL && certEnd > certBeg);
    certOnlyPemLen = (uint32_t)(certEnd - certBeg) + (uint32_t)strlen("-----END CERTIFICATE-----");
    certOnlyPem = (uint8_t *)BSL_SAL_Malloc(certOnlyPemLen + 2u);
    ASSERT_TRUE(certOnlyPem != NULL);
    (void)memcpy(certOnlyPem, certBeg, certOnlyPemLen);
    certOnlyPem[certOnlyPemLen++] = '\n';
    certOnlyPem[certOnlyPemLen] = '\0';
    BSL_SAL_FREE(lmPemStr);

    static const uint8_t rightLmAnchor[] = {0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x01u, 0x01u, 0x2au};
    static const uint8_t wrongModeAnchor[] = {0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u};
    static const uint8_t wrongCaAnchor[] = {0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x04u, 0x01u, 0x01u, 0x2au};
    static const uint8_t wrongLogAnchor[] = {0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x01u, 0x02u, 0x2au};
    static const uint8_t nonCanonAnchor[] = {0x80u, 0x01u};
    static const uint8_t validShortPat[] = {
        0x82u, 0xdbu, 0x4eu, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x03u, 0x01u, 0x01u, 0x03u, 0x03u,
        0x02u, 0x02u, 0x01u, 0x01u, 0x2au, 0x80u
    };
    static const uint8_t badRangePat[] = {0x05u, 0x02u};
    static const uint8_t appB1OddPat[] = {0x81u, 0xfdu, 0x59u};
    static const uint8_t appB1TruncMinPat[] = {0x81u, 0xfdu};
    static const uint8_t appB1TruncMaxPat[] = {0x81u, 0xfdu, 0x59u, 0x81u, 0xffu, 0xffu};
    static const uint8_t appB1InfMinPat[] = {0x80u, 0x42u};

    uint8_t validPat255[255];
    (void)memcpy(validPat255, validShortPat, 16u);
    validPat255[16] = 0x2au;
    (void)memset(validPat255 + 17u, 0x81u, 237u);
    validPat255[254] = 0x01u;

    const struct {
        const uint8_t *anchor;
        uint32_t anchorLen;
        const uint8_t *pat;
        uint32_t patLen;
        int32_t expectRet;
    } sharedRules[] = {
        {rightLmAnchor, sizeof(rightLmAnchor), validShortPat, sizeof(validShortPat), HITLS_SUCCESS},
        {rightLmAnchor, sizeof(rightLmAnchor), validPat255, sizeof(validPat255), HITLS_SUCCESS},
        {rightLmAnchor, sizeof(rightLmAnchor), badRangePat, sizeof(badRangePat), HITLS_MTC_ERR_PROPS_RANGE},
        {rightLmAnchor, sizeof(rightLmAnchor), appB1OddPat, sizeof(appB1OddPat), HITLS_MTC_ERR_PROPS_RANGE},
        {rightLmAnchor, sizeof(rightLmAnchor), appB1TruncMinPat, sizeof(appB1TruncMinPat), HITLS_MTC_ERR_PROPS_RANGE},
        {rightLmAnchor, sizeof(rightLmAnchor), appB1TruncMaxPat, sizeof(appB1TruncMaxPat), HITLS_MTC_ERR_PROPS_RANGE},
        {rightLmAnchor, sizeof(rightLmAnchor), appB1InfMinPat, sizeof(appB1InfMinPat), HITLS_MTC_ERR_PROPS_RANGE},
        {wrongModeAnchor, sizeof(wrongModeAnchor), validShortPat, sizeof(validShortPat), HITLS_MTC_ERR_PROPS_ID_MISMATCH},
        {wrongCaAnchor, sizeof(wrongCaAnchor), validShortPat, sizeof(validShortPat), HITLS_MTC_ERR_PROPS_ID_MISMATCH},
        {wrongLogAnchor, sizeof(wrongLogAnchor), validShortPat, sizeof(validShortPat), HITLS_MTC_ERR_PROPS_ID_MISMATCH},
        {nonCanonAnchor, sizeof(nonCanonAnchor), validShortPat, sizeof(validShortPat), HITLS_MTC_ERR_PROPS_OID},
    };

    char anchorHex[128];
    char patHex[600];
    uint8_t wireBlob[340];
    for (uint32_t i = 0; i < sizeof(sharedRules) / sizeof(sharedRules[0]); i++) {
        AppMtcBytesToHex(sharedRules[i].anchor, sharedRules[i].anchorLen, anchorHex);
        AppMtcBytesToHex(sharedRules[i].pat, sharedRules[i].patLen, patHex);
        HITLS_MtcServerCfg mtcCli = {
            .standaloneCert = kLmCertPath,
            .mtcKey = kMtcKeyPath,
            .anchorId = anchorHex,
            .landmarkPattern = patHex,
            .forceLandmark = true,
        };
        int32_t cliRet = ConfigureMtcServer(cliCfg, &mtcCli);

        uint32_t wireLen = AppMtcBuildPropsWire(sharedRules[i].anchor, sharedRules[i].anchorLen,
            sharedRules[i].pat, sharedRules[i].patLen, false, wireBlob, sizeof(wireBlob));
        ASSERT_TRUE(wireLen > 0u);
        ASSERT_TRUE(AppMtcWrapPemWithProps(certOnlyPem, certOnlyPemLen, wireBlob, wireLen, &mutPem, &mutPemLen));
        int32_t pemRet = HITLS_CFG_LoadMtcCertAndKeyBuffer(pemCfg, HITLS_MTC_CERT_MODE_LANDMARK,
            mutPem, mutPemLen, TLS_PARSE_FORMAT_PEM, keyRaw, keyRawLen, TLS_PARSE_FORMAT_PEM);
        BSL_SAL_FREE(mutPem);
        int32_t apiCfgRet = HITLS_CFG_SetMtcCertAndKey(apiCfg, HITLS_MTC_CERT_MODE_LANDMARK,
            lmCert, mtcKey, wireBlob, wireLen, true);
        int32_t apiCtxRet = HITLS_SetMtcCertAndKey(apiCtx, HITLS_MTC_CERT_MODE_LANDMARK,
            lmCert, mtcKey, wireBlob, wireLen, true);

        ASSERT_EQ(cliRet, sharedRules[i].expectRet);
        ASSERT_EQ(pemRet, sharedRules[i].expectRet);
        ASSERT_EQ(apiCfgRet, sharedRules[i].expectRet);
        ASSERT_EQ(apiCtxRet, sharedRules[i].expectRet);
    }

    /* CLI + PEM + API also all reject empty pattern, 33-byte anchor ID, and CLI 256-byte pattern hex */
    AppMtcBytesToHex(rightLmAnchor, sizeof(rightLmAnchor), anchorHex);
    HITLS_MtcServerCfg emptyPatCli = {
        .standaloneCert = kLmCertPath,
        .mtcKey = kMtcKeyPath,
        .anchorId = anchorHex,
        .landmarkPattern = "",
        .forceLandmark = true,
    };
    ASSERT_NE(ConfigureMtcServer(cliCfg, &emptyPatCli), HITLS_APP_SUCCESS);
    uint32_t emptyWireLen = AppMtcBuildPropsWire(rightLmAnchor, sizeof(rightLmAnchor),
        NULL, 0u, true, wireBlob, sizeof(wireBlob));
    ASSERT_TRUE(emptyWireLen > 0u);
    ASSERT_TRUE(AppMtcWrapPemWithProps(certOnlyPem, certOnlyPemLen, wireBlob, emptyWireLen, &mutPem, &mutPemLen));
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyBuffer(pemCfg, HITLS_MTC_CERT_MODE_LANDMARK,
        mutPem, mutPemLen, TLS_PARSE_FORMAT_PEM, keyRaw, keyRawLen, TLS_PARSE_FORMAT_PEM),
        HITLS_MTC_ERR_PROPS_RANGE);
    BSL_SAL_FREE(mutPem);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(apiCfg, HITLS_MTC_CERT_MODE_LANDMARK,
        lmCert, mtcKey, wireBlob, emptyWireLen, true), HITLS_MTC_ERR_PROPS_RANGE);
    ASSERT_EQ(HITLS_SetMtcCertAndKey(apiCtx, HITLS_MTC_CERT_MODE_LANDMARK,
        lmCert, mtcKey, wireBlob, emptyWireLen, true), HITLS_MTC_ERR_PROPS_RANGE);

    /* 33-byte anchor ID rejected across CLI, PEM, and API */
    uint8_t over33Anchor[33];
    (void)memset(over33Anchor, 0x01u, sizeof(over33Anchor));
    AppMtcBytesToHex(over33Anchor, sizeof(over33Anchor), anchorHex);
    AppMtcBytesToHex(validShortPat, sizeof(validShortPat), patHex);
    HITLS_MtcServerCfg over33Cli = {
        .standaloneCert = kLmCertPath,
        .mtcKey = kMtcKeyPath,
        .anchorId = anchorHex,
        .landmarkPattern = patHex,
        .forceLandmark = true,
    };
    ASSERT_NE(ConfigureMtcServer(cliCfg, &over33Cli), HITLS_APP_SUCCESS);
    uint32_t over33WireLen = AppMtcBuildPropsWire(over33Anchor, sizeof(over33Anchor),
        validShortPat, sizeof(validShortPat), false, wireBlob, sizeof(wireBlob));
    ASSERT_TRUE(over33WireLen > 0u);
    ASSERT_TRUE(AppMtcWrapPemWithProps(certOnlyPem, certOnlyPemLen, wireBlob, over33WireLen, &mutPem, &mutPemLen));
    ASSERT_EQ(HITLS_CFG_LoadMtcCertAndKeyBuffer(pemCfg, HITLS_MTC_CERT_MODE_LANDMARK,
        mutPem, mutPemLen, TLS_PARSE_FORMAT_PEM, keyRaw, keyRawLen, TLS_PARSE_FORMAT_PEM),
        HITLS_MTC_ERR_PROPS_OID);
    BSL_SAL_FREE(mutPem);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(apiCfg, HITLS_MTC_CERT_MODE_LANDMARK,
        lmCert, mtcKey, wireBlob, over33WireLen, true), HITLS_MTC_ERR_PROPS_OID);
    ASSERT_EQ(HITLS_SetMtcCertAndKey(apiCtx, HITLS_MTC_CERT_MODE_LANDMARK,
        lmCert, mtcKey, wireBlob, over33WireLen, true), HITLS_MTC_ERR_PROPS_OID);

    /* 256-byte pattern rejected by CLI hex length cap (wire TrustAnchorIDPattern is structurally u8 <= 255) */
    uint8_t over256Pat[256];
    (void)memcpy(over256Pat, validShortPat, 16u);
    over256Pat[16] = 0x2au;
    (void)memset(over256Pat + 17u, 0x81u, 238u);
    over256Pat[255] = 0x01u;
    AppMtcBytesToHex(rightLmAnchor, sizeof(rightLmAnchor), anchorHex);
    AppMtcBytesToHex(over256Pat, sizeof(over256Pat), patHex);
    HITLS_MtcServerCfg over256Cli = {
        .standaloneCert = kLmCertPath,
        .mtcKey = kMtcKeyPath,
        .anchorId = anchorHex,
        .landmarkPattern = patHex,
        .forceLandmark = true,
    };
    ASSERT_NE(ConfigureMtcServer(cliCfg, &over256Cli), HITLS_APP_SUCCESS);

EXIT:
    BSL_SAL_FREE(mutPem);
    BSL_SAL_FREE(certOnlyPem);
    BSL_SAL_FREE(lmPemStr);
    BSL_SAL_FREE(lmPemRaw);
    BSL_SAL_FREE(keyRaw);
    HITLS_X509_CertFree(lmCert);
    CRYPT_EAL_PkeyFreeCtx(mtcKey);
    HITLS_Free(apiCtx);
    HITLS_CFG_FreeConfig(apiCfg);
    HITLS_CFG_FreeConfig(pemCfg);
    HITLS_CFG_FreeConfig(cliCfg);
    if (appCtxCreated) {
        AppPrintErrorUioUnInit();
        HITLS_APP_FreeLibCtx();
    }
#endif
}
/* END_CASE */

#ifdef UT_APP_MTC_SUBTREE_JSON_DEPS
typedef struct {
    int savedStderr;
    int pipeFd[2];
} AppStderrCapture;

static bool AppStderrCaptureBegin(AppStderrCapture *cap)
{
    cap->savedStderr = -1;
    cap->pipeFd[0] = -1;
    cap->pipeFd[1] = -1;
    if (pipe(cap->pipeFd) != 0) {
        return false;
    }
    cap->savedStderr = dup(STDERR_FILENO);
    if (cap->savedStderr < 0) {
        (void)close(cap->pipeFd[0]);
        (void)close(cap->pipeFd[1]);
        cap->pipeFd[0] = -1;
        cap->pipeFd[1] = -1;
        return false;
    }
    (void)fflush(stderr);
    if (dup2(cap->pipeFd[1], STDERR_FILENO) < 0) {
        (void)close(cap->savedStderr);
        (void)close(cap->pipeFd[0]);
        (void)close(cap->pipeFd[1]);
        cap->savedStderr = -1;
        cap->pipeFd[0] = -1;
        cap->pipeFd[1] = -1;
        return false;
    }
    (void)close(cap->pipeFd[1]);
    cap->pipeFd[1] = -1;
    return true;
}

static size_t AppStderrCaptureEnd(AppStderrCapture *cap, char *buf, size_t bufCap)
{
    size_t total = 0;
    if (buf != NULL && bufCap > 0) {
        buf[0] = '\0';
    }
    if (cap->savedStderr >= 0) {
        (void)fflush(stderr);
        (void)dup2(cap->savedStderr, STDERR_FILENO);
        (void)close(cap->savedStderr);
        cap->savedStderr = -1;
    }
    if (cap->pipeFd[0] >= 0) {
        if (buf != NULL && bufCap > 1u) {
            while (total + 1u < bufCap) {
                ssize_t n = read(cap->pipeFd[0], buf + total, bufCap - 1u - total);
                if (n > 0) {
                    total += (size_t)n;
                    continue;
                }
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                break;
            }
            buf[total] = '\0';
        }
        (void)close(cap->pipeFd[0]);
        cap->pipeFd[0] = -1;
    }
    return total;
}

static bool AppWriteBytesToFile(const char *path, const void *data, size_t len)
{
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return false;
    }
    bool ok = (len == 0) || (fwrite(data, 1, len, fp) == len);
    if (fclose(fp) != 0) {
        ok = false;
    }
    return ok;
}
#endif /* UT_APP_MTC_SUBTREE_JSON_DEPS */

#ifdef UT_APP_MTC_P256_PEM_DEPS
static bool AppWritePemFile(const char *path, const char *label, const uint8_t *der, uint32_t derLen)
{
    uint32_t b64Cap = ((derLen + 2u) / 3u) * 4u + 16u;
    char *b64 = (char *)malloc(b64Cap);
    if (b64 == NULL) {
        return false;
    }
    uint32_t b64Len = b64Cap;
    bool ok = (BSL_BASE64_Encode(der, derLen, b64, &b64Len) == BSL_SUCCESS);
    FILE *fp = ok ? fopen(path, "wb") : NULL;
    if (fp != NULL) {
        if (fprintf(fp, "-----BEGIN %s-----\n", label) < 0) {
            ok = false;
        }
        for (uint32_t i = 0; ok && i < b64Len; i += 64u) {
            uint32_t chunk = (b64Len - i > 64u) ? 64u : (b64Len - i);
            if (fwrite(b64 + i, 1, chunk, fp) != chunk || fputc('\n', fp) == EOF) {
                ok = false;
            }
        }
        if (ok && fprintf(fp, "-----END %s-----\n", label) < 0) {
            ok = false;
        }
        if (fclose(fp) != 0) {
            ok = false;
        }
    } else {
        ok = false;
    }
    free(b64);
    return ok;
}

static bool AppExtractCertOnlyPem(const char *path, uint8_t **outBuf, uint32_t *outLen)
{
    uint8_t *raw = NULL;
    uint32_t rawLen = 0;
    if (BSL_SAL_ReadFile(path, &raw, &rawLen) != BSL_SUCCESS) {
        return false;
    }
    char *str = (char *)BSL_SAL_Malloc(rawLen + 1u);
    if (str == NULL) {
        BSL_SAL_FREE(raw);
        return false;
    }
    (void)memcpy(str, raw, rawLen);
    str[rawLen] = '\0';
    BSL_SAL_FREE(raw);

    const char *beg = strstr(str, "-----BEGIN CERTIFICATE-----");
    const char *end = (beg != NULL) ? strstr(beg, "-----END CERTIFICATE-----") : NULL;
    if (beg == NULL || end == NULL || end <= beg) {
        BSL_SAL_FREE(str);
        return false;
    }
    uint32_t len = (uint32_t)(end - beg) + (uint32_t)strlen("-----END CERTIFICATE-----");
    uint8_t *buf = (uint8_t *)BSL_SAL_Malloc(len + 2u);
    if (buf == NULL) {
        BSL_SAL_FREE(str);
        return false;
    }
    (void)memcpy(buf, beg, len);
    buf[len++] = '\n';
    buf[len] = '\0';
    BSL_SAL_FREE(str);
    *outBuf = buf;
    *outLen = len;
    return true;
}
#endif /* UT_APP_MTC_P256_PEM_DEPS */

#ifdef UT_APP_MTC_CLIENT_TRUST_DEPS
typedef struct {
    uint8_t *data;
    uint32_t len;
    uint32_t cap;
} AppDerBuf;

static void AppDerFree(AppDerBuf *b)
{
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static bool AppDerReserve(AppDerBuf *b, uint32_t extra)
{
    if (b->len + extra <= b->cap) {
        return true;
    }
    uint32_t newCap = (b->cap == 0) ? 256u : b->cap * 2u;
    while (newCap < b->len + extra) {
        newCap *= 2u;
    }
    uint8_t *p = (uint8_t *)realloc(b->data, newCap);
    if (p == NULL) {
        return false;
    }
    b->data = p;
    b->cap = newCap;
    return true;
}

static bool AppDerAppendRaw(AppDerBuf *b, const uint8_t *src, uint32_t len)
{
    if (len == 0) {
        return true;
    }
    if (!AppDerReserve(b, len)) {
        return false;
    }
    (void)memcpy(b->data + b->len, src, len);
    b->len += len;
    return true;
}

static bool AppDerAppendTlv(AppDerBuf *b, uint8_t tag, const uint8_t *val, uint32_t len)
{
    uint8_t hdr[6];
    uint32_t hlen = 0;
    hdr[hlen++] = tag;
    if (len < 0x80u) {
        hdr[hlen++] = (uint8_t)len;
    } else if (len <= 0xFFu) {
        hdr[hlen++] = 0x81u;
        hdr[hlen++] = (uint8_t)len;
    } else {
        hdr[hlen++] = 0x82u;
        hdr[hlen++] = (uint8_t)((len >> 8) & 0xFFu);
        hdr[hlen++] = (uint8_t)(len & 0xFFu);
    }
    return AppDerAppendRaw(b, hdr, hlen) && AppDerAppendRaw(b, val, len);
}

static bool AppDerAppendU64Int(AppDerBuf *b, uint64_t val)
{
    uint8_t buf[9];
    uint32_t n = 0;
    uint64_t tmp = val;
    do {
        buf[sizeof(buf) - 1u - n] = (uint8_t)(tmp & 0xFFu);
        n++;
        tmp >>= 8;
    } while (tmp > 0);
    if ((buf[sizeof(buf) - n] & 0x80u) != 0) {
        buf[sizeof(buf) - 1u - n] = 0x00u;
        n++;
    }
    return AppDerAppendTlv(b, BSL_ASN1_TAG_INTEGER, &buf[sizeof(buf) - n], n);
}

static bool AppBuildTestMtcCaPemEx(const char *path, const uint8_t *caId, uint32_t caIdLen,
    const uint8_t *spkiDer, uint32_t spkiLen, uint64_t minSerial, uint64_t maxSerial,
    bool includeMtcExt, bool extCritical, bool hasKeyCertSign, bool useTrustAnchorDn, bool useUnsignedAlg,
    bool invalidMonth, bool invalidIssuerStr)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t unsignedAlgDer[] = {
        0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24
    };
    static const uint8_t ed25519AlgDer[] = {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70};
    static const uint8_t validityDerValid[] = {
        0x30, 0x1E,
        0x17, 0x0D, '2','6','0','1','0','1','0','0','0','0','0','0','Z',
        0x17, 0x0D, '3','6','0','1','0','1','0','0','0','0','0','0','Z'
    };
    static const uint8_t validityDerBadMonth[] = {
        0x30, 0x1E,
        0x17, 0x0D, '2','6','1','3','0','1','0','0','0','0','0','0','Z',
        0x17, 0x0D, '3','6','0','1','0','1','0','0','0','0','0','0','Z'
    };
    const uint8_t *validityDer = invalidMonth ? validityDerBadMonth : validityDerValid;
    uint32_t validityDerLen = invalidMonth ? sizeof(validityDerBadMonth) : sizeof(validityDerValid);
    static const uint8_t rdnaOid[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03};
    static const uint8_t cnTestNameDer[] = {
        0x30, 0x0F, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x04, 'T', 'e', 's', 't'
    };
    static const uint8_t cnBadTagNameDer[] = {
        0x30, 0x0F, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x02, 0x04, 'T', 'e', 's', 't'
    };
    static const uint8_t peMtcCaOid[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x26};
    static const uint8_t bcTrueExt[] = {
        0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF
    };
    static const uint8_t kuCertSignExt[] = {
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x02, 0x04
    };
    static const uint8_t kuDigSigExt[] = {
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80
    };

    AppDerBuf atv = {0}, rdn = {0}, setSeq = {0}, name = {0};
    AppDerBuf mtcValBody = {0}, mtcValSeq = {0}, mtcExtBody = {0}, mtcExt = {0};
    AppDerBuf exts = {0}, extSeq = {0}, tbsBody = {0}, tbs = {0}, certBody = {0}, cert = {0};
    uint8_t boolTrue = 0xFFu;
    uint8_t emptyBitStr = 0x00u;
    uint8_t dummySigBitStr[5] = {0x00u, 0x01u, 0x02u, 0x03u, 0x04u};

    const uint8_t *sigAlg = useUnsignedAlg ? unsignedAlgDer : ed25519AlgDer;
    uint32_t sigAlgLen = useUnsignedAlg ? sizeof(unsignedAlgDer) : sizeof(ed25519AlgDer);

    bool ok = true;
    if (invalidIssuerStr) {
        ok = AppDerAppendRaw(&name, cnBadTagNameDer, sizeof(cnBadTagNameDer));
    } else if (useTrustAnchorDn) {
        ok = AppDerAppendTlv(&atv, BSL_ASN1_TAG_OBJECT_ID, rdnaOid, sizeof(rdnaOid)) &&
             AppDerAppendTlv(&atv, BSL_ASN1_TAG_RALATIVE_ID, caId, caIdLen) &&
             AppDerAppendTlv(&rdn, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, atv.data, atv.len) &&
             AppDerAppendTlv(&setSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET, rdn.data, rdn.len) &&
             AppDerAppendTlv(&name, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, setSeq.data, setSeq.len);
    } else {
        ok = AppDerAppendRaw(&name, cnTestNameDer, sizeof(cnTestNameDer));
    }

    ok = ok && AppDerAppendRaw(&exts, bcTrueExt, sizeof(bcTrueExt)) &&
         AppDerAppendRaw(&exts, hasKeyCertSign ? kuCertSignExt : kuDigSigExt,
             hasKeyCertSign ? sizeof(kuCertSignExt) : sizeof(kuDigSigExt));
    if (ok && includeMtcExt) {
        ok = AppDerAppendRaw(&mtcValBody, ed25519AlgDer, sizeof(ed25519AlgDer)) &&
             AppDerAppendU64Int(&mtcValBody, minSerial) &&
             AppDerAppendU64Int(&mtcValBody, maxSerial) &&
             AppDerAppendTlv(&mtcValSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                 mtcValBody.data, mtcValBody.len) &&
             AppDerAppendTlv(&mtcExtBody, BSL_ASN1_TAG_OBJECT_ID, peMtcCaOid, sizeof(peMtcCaOid)) &&
             (!extCritical || AppDerAppendTlv(&mtcExtBody, BSL_ASN1_TAG_BOOLEAN, &boolTrue, 1u)) &&
             AppDerAppendTlv(&mtcExtBody, BSL_ASN1_TAG_OCTETSTRING, mtcValSeq.data, mtcValSeq.len) &&
             AppDerAppendTlv(&mtcExt, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                 mtcExtBody.data, mtcExtBody.len) &&
             AppDerAppendRaw(&exts, mtcExt.data, mtcExt.len);
    }
    ok = ok && AppDerAppendTlv(&extSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, exts.data, exts.len) &&
         AppDerAppendRaw(&tbsBody, v3Der, sizeof(v3Der)) &&
         AppDerAppendU64Int(&tbsBody, 1u) &&
         AppDerAppendRaw(&tbsBody, sigAlg, sigAlgLen) &&
         AppDerAppendRaw(&tbsBody, name.data, name.len) &&
         AppDerAppendRaw(&tbsBody, validityDer, validityDerLen) &&
         AppDerAppendRaw(&tbsBody, name.data, name.len) &&
         AppDerAppendRaw(&tbsBody, spkiDer, spkiLen) &&
         AppDerAppendTlv(&tbsBody, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u,
             extSeq.data, extSeq.len) &&
         AppDerAppendTlv(&tbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, tbsBody.data, tbsBody.len) &&
         AppDerAppendRaw(&certBody, tbs.data, tbs.len) &&
         AppDerAppendRaw(&certBody, sigAlg, sigAlgLen) &&
         AppDerAppendTlv(&certBody, BSL_ASN1_TAG_BITSTRING,
             useUnsignedAlg ? &emptyBitStr : dummySigBitStr,
             useUnsignedAlg ? 1u : sizeof(dummySigBitStr)) &&
         AppDerAppendTlv(&cert, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, certBody.data, certBody.len) &&
         AppWritePemFile(path, "CERTIFICATE", cert.data, cert.len);

    AppDerFree(&atv);
    AppDerFree(&rdn);
    AppDerFree(&setSeq);
    AppDerFree(&name);
    AppDerFree(&mtcValBody);
    AppDerFree(&mtcValSeq);
    AppDerFree(&mtcExtBody);
    AppDerFree(&mtcExt);
    AppDerFree(&exts);
    AppDerFree(&extSeq);
    AppDerFree(&tbsBody);
    AppDerFree(&tbs);
    AppDerFree(&certBody);
    AppDerFree(&cert);
    return ok;
}

static bool AppBuildTestMtcCaPem(const char *path, const uint8_t *caId, uint32_t caIdLen,
    const uint8_t *spkiDer, uint32_t spkiLen, uint64_t minSerial, uint64_t maxSerial,
    bool includeMtcExt, bool extCritical, bool hasKeyCertSign, bool useTrustAnchorDn, bool useUnsignedAlg)
{
    return AppBuildTestMtcCaPemEx(path, caId, caIdLen, spkiDer, spkiLen, minSerial, maxSerial,
        includeMtcExt, extCritical, hasKeyCertSign, useTrustAnchorDn, useUnsignedAlg, false, false);
}

STUB_DEFINE_RET3(int32_t, HITLS_CFG_SetCertificate, HITLS_Config *, HITLS_CERT_X509 *, bool);
STUB_DEFINE_RET3(int32_t, HITLS_CFG_SetPrivateKey, HITLS_Config *, HITLS_CERT_Key *, bool);
STUB_DEFINE_RET2(int32_t, HITLS_CFG_SetMtcTrustStore, HITLS_Config *, const HITLS_MTC_TrustStore *);
STUB_DEFINE_RET4(int32_t, HITLS_CFG_AddCertToStore, HITLS_Config *, HITLS_CERT_X509 *, HITLS_CERT_StoreType, bool);

static uint32_t g_addCertToStoreCalls = 0;

static int32_t StubFailSecondAddCertToStore(HITLS_Config *config, HITLS_CERT_X509 *cert,
    HITLS_CERT_StoreType storeType, bool isClone)
{
    g_addCertToStoreCalls++;
    if (g_addCertToStoreCalls == 2u) {
        return HITLS_MEMALLOC_FAIL;
    }
    real_HITLS_CFG_AddCertToStore_func_t realFn = get_real_HITLS_CFG_AddCertToStore();
    return (realFn != NULL) ? realFn(config, cert, storeType, isClone) : HITLS_MEMALLOC_FAIL;
}

static int32_t StubFailSetCert(HITLS_Config *config, HITLS_CERT_X509 *cert, bool isClone)
{
    (void)config;
    (void)cert;
    (void)isClone;
    return HITLS_MEMALLOC_FAIL;
}

static int32_t StubFailSetPrivKey(HITLS_Config *config, HITLS_CERT_Key *privateKey, bool isClone)
{
    (void)config;
    (void)privateKey;
    (void)isClone;
    return HITLS_MEMALLOC_FAIL;
}

static int32_t StubFailSetMtcTrustStore(HITLS_Config *config, const HITLS_MTC_TrustStore *store)
{
    (void)config;
    (void)store;
    return HITLS_MEMALLOC_FAIL;
}

static bool AppExtractFirstChildTlv(const uint8_t *seqDer, uint32_t seqDerLen,
    const uint8_t **childOut, uint32_t *childLenOut)
{
    if (seqDer == NULL || seqDerLen < 4u || seqDer[0] != 0x30u) {
        return false;
    }
    uint32_t off = 1u;
    if ((seqDer[off] & 0x80u) == 0) {
        off++;
    } else {
        uint32_t n = seqDer[off++] & 0x7Fu;
        if (n == 0 || n > 2u || off + n > seqDerLen) {
            return false;
        }
        off += n;
    }
    if (off + 2u > seqDerLen) {
        return false;
    }
    uint32_t cStart = off;
    off++;
    uint32_t cValLen = 0;
    if ((seqDer[off] & 0x80u) == 0) {
        cValLen = seqDer[off++];
    } else {
        uint32_t n = seqDer[off++] & 0x7Fu;
        if (n == 0 || n > 2u || off + n > seqDerLen) {
            return false;
        }
        for (uint32_t i = 0; i < n; i++) {
            cValLen = (cValLen << 8) | seqDer[off++];
        }
    }
    if (off + cValLen > seqDerLen) {
        return false;
    }
    *childOut = seqDer + cStart;
    *childLenOut = (off + cValLen) - cStart;
    return true;
}

static bool AppBuildVerifiableLandmarkMtcCert(const uint8_t *caId, uint32_t caIdLen,
    HITLS_X509_Cert **certOut, CRYPT_EAL_PkeyCtx **keyOut, uint8_t *rootHashOut, uint32_t *rootHashLenOut)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t mtcAlgDer[] = {0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43};
    static const uint8_t rdnaOid[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03};
    static const uint8_t validityDer[] = {
        0x30, 0x1E,
        0x17, 0x0D, '2', '0', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
        0x17, 0x0D, '4', '9', '1', '2', '3', '1', '2', '3', '5', '9', '5', '9', 'Z'
    };
    static const uint8_t emptyNameDer[] = {0x30, 0x00};
    static const uint8_t extsBodyDer[] = {
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00,
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80,
        0x30, 0x13, 0x06, 0x03, 0x55, 0x1D, 0x25, 0x04, 0x0C, 0x30, 0x0A,
            0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        0x30, 0x1E, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x01, 0x01, 0xFF, 0x04, 0x14,
            0x30, 0x12, 0x82, 0x10, 'm', 't', 'c', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't'
    };
    static const uint8_t proof1Leaf[] = {
        0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    CRYPT_EAL_PkeyCtx *key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDSA);
    BSL_Buffer spki = {0};
    AppDerBuf atv = {0}, rdn = {0}, rdnSet = {0}, issuer = {0};
    AppDerBuf extSeq = {0}, extWrap = {0}, tbsBody = {0}, tbs = {0};
    AppDerBuf bitStr = {0}, certBody = {0}, certDer = {0};
    CRYPT_EAL_MdCtx *md = NULL;
    HITLS_X509_Cert *cert = NULL;
    bool ok = false;

    if (key == NULL || CRYPT_EAL_PkeySetParaById(key, CRYPT_ECC_NISTP256) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeyGen(key) != CRYPT_SUCCESS ||
        CRYPT_EAL_EncodeBuffKey(key, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &spki) != CRYPT_SUCCESS) {
        goto CLEANUP;
    }

    uint8_t zeroUnused = 0;
    if (!AppDerAppendTlv(&atv, BSL_ASN1_TAG_OBJECT_ID, rdnaOid, sizeof(rdnaOid)) ||
        !AppDerAppendTlv(&atv, BSL_ASN1_TAG_RALATIVE_ID, caId, caIdLen) ||
        !AppDerAppendTlv(&rdn, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, atv.data, atv.len) ||
        !AppDerAppendTlv(&rdnSet, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET, rdn.data, rdn.len) ||
        !AppDerAppendTlv(&issuer, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, rdnSet.data, rdnSet.len) ||
        !AppDerAppendTlv(&extSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
            extsBodyDer, sizeof(extsBodyDer)) ||
        !AppDerAppendTlv(&extWrap, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u,
            extSeq.data, extSeq.len) ||
        !AppDerAppendRaw(&tbsBody, v3Der, sizeof(v3Der)) ||
        !AppDerAppendU64Int(&tbsBody, (UINT64_C(1) << 48)) ||
        !AppDerAppendRaw(&tbsBody, mtcAlgDer, sizeof(mtcAlgDer)) ||
        !AppDerAppendRaw(&tbsBody, issuer.data, issuer.len) ||
        !AppDerAppendRaw(&tbsBody, validityDer, sizeof(validityDer)) ||
        !AppDerAppendRaw(&tbsBody, emptyNameDer, sizeof(emptyNameDer)) ||
        !AppDerAppendRaw(&tbsBody, spki.data, spki.dataLen) ||
        !AppDerAppendRaw(&tbsBody, extWrap.data, extWrap.len) ||
        !AppDerAppendTlv(&tbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, tbsBody.data, tbsBody.len) ||
        !AppDerAppendRaw(&bitStr, &zeroUnused, 1u) ||
        !AppDerAppendRaw(&bitStr, proof1Leaf, sizeof(proof1Leaf)) ||
        !AppDerAppendRaw(&certBody, tbs.data, tbs.len) ||
        !AppDerAppendRaw(&certBody, mtcAlgDer, sizeof(mtcAlgDer)) ||
        !AppDerAppendTlv(&certBody, BSL_ASN1_TAG_BITSTRING, bitStr.data, bitStr.len) ||
        !AppDerAppendTlv(&certDer, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, certBody.data, certBody.len)) {
        goto CLEANUP;
    }

    const uint8_t *spkiAlgTlv = NULL;
    uint32_t spkiAlgTlvLen = 0;
    uint8_t spkiHash[32];
    uint32_t spkiHashLen = sizeof(spkiHash);
    if (!AppExtractFirstChildTlv(spki.data, spki.dataLen, &spkiAlgTlv, &spkiAlgTlvLen) ||
        CRYPT_EAL_Md(CRYPT_MD_SHA256, spki.data, spki.dataLen, spkiHash, &spkiHashLen) != CRYPT_SUCCESS) {
        goto CLEANUP;
    }
    static const uint8_t leafPrefix[] = {0x00, 0x00, 0x00, 0x00, 0x01};
    uint8_t octetHdr[2] = {BSL_ASN1_TAG_OCTETSTRING, (uint8_t)spkiHashLen};
    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    if (md == NULL || CRYPT_EAL_MdInit(md) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, leafPrefix, sizeof(leafPrefix)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, v3Der, sizeof(v3Der)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, issuer.data, issuer.len) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, validityDer, sizeof(validityDer)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, emptyNameDer, sizeof(emptyNameDer)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, spkiAlgTlv, spkiAlgTlvLen) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, octetHdr, sizeof(octetHdr)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, spkiHash, spkiHashLen) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, extWrap.data, extWrap.len) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdFinal(md, rootHashOut, rootHashLenOut) != CRYPT_SUCCESS) {
        goto CLEANUP;
    }

    BSL_Buffer enc = {certDer.data, certDer.len};
    if (HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &enc, &cert) != HITLS_PKI_SUCCESS) {
        goto CLEANUP;
    }
    *certOut = cert;
    *keyOut = key;
    cert = NULL;
    key = NULL;
    ok = true;

CLEANUP:
    HITLS_X509_CertFree(cert);
    CRYPT_EAL_MdFreeCtx(md);
    CRYPT_EAL_PkeyFreeCtx(key);
    BSL_SAL_FREE(spki.data);
    AppDerFree(&atv);
    AppDerFree(&rdn);
    AppDerFree(&rdnSet);
    AppDerFree(&issuer);
    AppDerFree(&extSeq);
    AppDerFree(&extWrap);
    AppDerFree(&tbsBody);
    AppDerFree(&tbs);
    AppDerFree(&bitStr);
    AppDerFree(&certBody);
    AppDerFree(&certDer);
    return ok;
}
#endif /* UT_APP_MTC_CLIENT_TRUST_DEPS */

#ifdef UT_APP_MTC_ENC_KEY_DEPS
typedef struct {
    const char *pwd;
    uint32_t calls;
} AppTestPwdState;

static int32_t AppTestPasswordCb(char *buf, int32_t bufLen, int32_t flag, void *userdata)
{
    (void)flag;
    AppTestPwdState *st = (AppTestPwdState *)userdata;
    if (st == NULL || st->pwd == NULL || buf == NULL || bufLen <= 0) {
        return 0;
    }
    st->calls++;
    size_t len = strlen(st->pwd);
    if (len >= (size_t)bufLen) {
        return 0;
    }
    (void)memcpy(buf, st->pwd, len + 1u);
    return (int32_t)len;
}
#endif /* UT_APP_MTC_ENC_KEY_DEPS */

#ifdef UT_APP_MTC_P256_PEM_DEPS
static int RunSingleMtcHandshake(HITLS_Config *serverCfg, HITLS_Config *clientCfg,
    bool *serverUseMtc, bool *serverUseLandmark, uint8_t *peerAnchorsOut, uint32_t peerAnchorsCap,
    uint32_t *peerAnchorsLenOut)
{
    int fds[2] = {-1, -1};
    int rc = -1;
    HITLS_Ctx *sCtx = NULL;
    HITLS_Ctx *cCtx = NULL;
    BSL_UIO *sUio = NULL;
    BSL_UIO *cUio = NULL;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        return -1;
    }
    int flags0 = fcntl(fds[0], F_GETFL, 0);
    int flags1 = fcntl(fds[1], F_GETFL, 0);
    if (flags0 < 0 || flags1 < 0 ||
        fcntl(fds[0], F_SETFL, flags0 | O_NONBLOCK) != 0 ||
        fcntl(fds[1], F_SETFL, flags1 | O_NONBLOCK) != 0) {
        goto EXIT;
    }
    sCtx = HITLS_New(serverCfg);
    cCtx = HITLS_New(clientCfg);
    sUio = BSL_UIO_New(BSL_UIO_TcpMethod());
    cUio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (sCtx == NULL || cCtx == NULL || sUio == NULL || cUio == NULL ||
        BSL_UIO_Ctrl(sUio, BSL_UIO_SET_FD, (int32_t)sizeof(fds[0]), &fds[0]) != 0 ||
        BSL_UIO_Ctrl(cUio, BSL_UIO_SET_FD, (int32_t)sizeof(fds[1]), &fds[1]) != 0 ||
        HITLS_SetUio(sCtx, sUio) != HITLS_SUCCESS ||
        HITLS_SetUio(cCtx, cUio) != HITLS_SUCCESS) {
        goto EXIT;
    }
    BSL_UIO_Free(sUio);
    sUio = NULL;
    BSL_UIO_Free(cUio);
    cUio = NULL;

    bool sDone = false;
    bool cDone = false;
    for (uint32_t iter = 0; iter < 500u && (!sDone || !cDone); iter++) {
        if (!cDone) {
            int32_t r = HITLS_Connect(cCtx);
            if (r == HITLS_SUCCESS) {
                cDone = true;
            } else if (r != HITLS_REC_NORMAL_RECV_BUF_EMPTY && r != HITLS_REC_NORMAL_IO_BUSY) {
                goto EXIT;
            }
        }
        if (!sDone) {
            int32_t r = HITLS_Accept(sCtx);
            if (r == HITLS_SUCCESS) {
                sDone = true;
            } else if (r != HITLS_REC_NORMAL_RECV_BUF_EMPTY && r != HITLS_REC_NORMAL_IO_BUSY) {
                goto EXIT;
            }
        }
        if (!sDone || !cDone) {
            (void)usleep(1000);
        }
    }
    if (!sDone || !cDone) {
        goto EXIT;
    }
    if (serverUseMtc != NULL && serverUseLandmark != NULL) {
        (void)HITLS_GetMtcNegotiatedInfo(sCtx, serverUseMtc, serverUseLandmark);
    }
    if (peerAnchorsLenOut != NULL) {
        const uint8_t *ids = NULL;
        uint32_t idsLen = 0;
        (void)HITLS_GetPeerTrustAnchorIds(cCtx, &ids, &idsLen);
        *peerAnchorsLenOut = idsLen;
        if (peerAnchorsOut != NULL && ids != NULL && idsLen <= peerAnchorsCap) {
            (void)memcpy(peerAnchorsOut, ids, idsLen);
        }
    }
    rc = 0;

EXIT:
    BSL_UIO_Free(sUio);
    BSL_UIO_Free(cUio);
    HITLS_Free(cCtx);
    HITLS_Free(sCtx);
    if (fds[0] >= 0) {
        (void)close(fds[0]);
    }
    if (fds[1] >= 0) {
        (void)close(fds[1]);
    }
    return rc;
}
#endif /* UT_APP_MTC_P256_PEM_DEPS */

/**
 * @test   UT_HITLS_APP_MtcClientTrustAndOwnership_TC001
 * @spec   PR 1994 C09 / C14 / T4.1
 * @title  Verify ConfigureMtcClient CA classification, error non-masking, and trust-store ownership lifecycle.
 * @precon HITLS_TLS_MTC enabled.
 * @brief  1. Build valid and 5 malformed MTC CA certificates, an Ed25519 raw pubkey, and a valid subtree JSON.
 *         2. Test ConfigureMtcClient across MTC CA, malformed MTC CAs, ordinary X.509 CA, raw pubkey, and ca_id-only.
 *         3. Verify snapshot ownership: failure preserves previous trust store, replacement frees old, NULL clears,
 *            and caller freeing its HITLS_MTC_TrustStore leaves attached config snapshot intact.
 * @expect Valid inputs succeed; all malformed MTC CAs fail without being masked by X.509 fallback; ownership is clean.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_MtcClientTrustAndOwnership_TC001(void)
{
#ifndef UT_APP_MTC_CLIENT_TRUST_DEPS
    SKIP_TEST();
#else
    char dirTmpl[] = "/tmp/hitls_mtc_t41_XXXXXX";
    char *tmpDir = NULL;
    char validCaPath[256] = {0};
    char nonCritCaPath[256] = {0};
    char badSerialCaPath[256] = {0};
    char noKcsCaPath[256] = {0};
    char unsignedNoExtPath[256] = {0};
    char rdnaNoExtPath[256] = {0};
    char rawPubPath[256] = {0};
    char validJsonPath[256] = {0};
    char badJsonPath[256] = {0};
    char certASubtreeJsonPath[256] = {0};
    char certBSubtreeJsonPath[256] = {0};
    char badMtcBundlePath[256] = {0};
    char badPemBundlePath[256] = {0};
    char truncPemBundlePath[256] = {0};
    char badDerBundlePath[256] = {0};
    char badTimeCertPath[256] = {0};
    char badTimeBundlePath[256] = {0};
    char badIssuerCertPath[256] = {0};
    char badIssuerBundlePath[256] = {0};
    char caThenNonCaBundlePath[256] = {0};
    char twoX509CaBundlePath[256] = {0};
    char dupSameMtcCaBundlePath[256] = {0};
    char validHybridBundlePath[256] = {0};
    char validCa2Path[256] = {0};
    char twoMtcCaBundlePath[256] = {0};
    char logOnlyJsonPath[256] = {0};
    char explicitCaAJsonPath[256] = {0};
    char unknownCaIdJsonPath[256] = {0};
    char unknownLogIdJsonPath[256] = {0};

    CRYPT_EAL_PkeyCtx *caKey = NULL;
    BSL_Buffer spkiDer = {0};
    HITLS_Config *cfg = NULL;
    HITLS_Config *srvVerifyCfg = NULL;
    HITLS_Config *x509SrvCfg = NULL;
    HITLS_Config *auxCfg = NULL;
#ifdef UT_APP_MTC_ENC_KEY_DEPS
    HITLS_Config *pwdCfg = NULL;
    CRYPT_EAL_LibCtx *pwdLibCtx = NULL;
#endif
    HITLS_X509_List *bundleList = NULL;
    uint8_t *tmpBufA = NULL;
    uint8_t *tmpBufB = NULL;
    uint8_t *tmpCombined = NULL;
    HITLS_X509_Cert *leafMtcCert = NULL;
    CRYPT_EAL_PkeyCtx *leafMtcKey = NULL;
    HITLS_MTC_TrustStore *storeA = NULL;
    HITLS_MTC_TrustStore *storeB = NULL;
    bool appCtxCreated = false;

    ASSERT_TRUE(APP_Create_LibCtx() != NULL);
    appCtxCreated = true;
    ASSERT_EQ(AppPrintErrorUioInit(stderr), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_CertMethodInit(), HITLS_SUCCESS);
    HITLS_CryptMethodInit();
    AppInitTestRand();

    tmpDir = mkdtemp(dirTmpl);
    ASSERT_TRUE(tmpDir != NULL);
    ASSERT_TRUE(snprintf(validCaPath, sizeof(validCaPath), "%s/valid_ca.pem", tmpDir) > 0);
    ASSERT_TRUE(snprintf(nonCritCaPath, sizeof(nonCritCaPath), "%s/noncrit_ca.pem", tmpDir) > 0);
    ASSERT_TRUE(snprintf(badSerialCaPath, sizeof(badSerialCaPath), "%s/badserial_ca.pem", tmpDir) > 0);
    ASSERT_TRUE(snprintf(noKcsCaPath, sizeof(noKcsCaPath), "%s/nokcs_ca.pem", tmpDir) > 0);
    ASSERT_TRUE(snprintf(unsignedNoExtPath, sizeof(unsignedNoExtPath), "%s/unsigned_noext.pem", tmpDir) > 0);
    ASSERT_TRUE(snprintf(rdnaNoExtPath, sizeof(rdnaNoExtPath), "%s/rdna_noext.pem", tmpDir) > 0);
    ASSERT_TRUE(snprintf(rawPubPath, sizeof(rawPubPath), "%s/raw_pub.pem", tmpDir) > 0);
    ASSERT_TRUE(snprintf(validJsonPath, sizeof(validJsonPath), "%s/valid_subtree.json", tmpDir) > 0);
    ASSERT_TRUE(snprintf(badJsonPath, sizeof(badJsonPath), "%s/bad_subtree.json", tmpDir) > 0);

    caKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(caKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_EncodeBuffKey(caKey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &spkiDer), CRYPT_SUCCESS);
    ASSERT_TRUE(AppWritePemFile(rawPubPath, "PUBLIC KEY", spkiDer.data, spkiDer.dataLen));

    static const uint8_t caId[] = {0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u};
    const uint64_t minSer = (UINT64_C(1) << 48);
    const uint64_t maxSer = (UINT64_C(4) << 48) - 1u;

    ASSERT_TRUE(AppBuildTestMtcCaPem(validCaPath, caId, sizeof(caId), spkiDer.data, spkiDer.dataLen,
        minSer, maxSer, true, true, true, true, true));
    ASSERT_TRUE(AppBuildTestMtcCaPem(nonCritCaPath, caId, sizeof(caId), spkiDer.data, spkiDer.dataLen,
        minSer, maxSer, true, false, true, true, true));
    ASSERT_TRUE(AppBuildTestMtcCaPem(badSerialCaPath, caId, sizeof(caId), spkiDer.data, spkiDer.dataLen,
        maxSer, minSer, true, true, true, true, true));
    ASSERT_TRUE(AppBuildTestMtcCaPem(noKcsCaPath, caId, sizeof(caId), spkiDer.data, spkiDer.dataLen,
        minSer, maxSer, true, true, false, true, true));
    ASSERT_TRUE(AppBuildTestMtcCaPem(unsignedNoExtPath, caId, sizeof(caId), spkiDer.data, spkiDer.dataLen,
        minSer, maxSer, false, true, true, false, true));
    ASSERT_TRUE(AppBuildTestMtcCaPem(rdnaNoExtPath, caId, sizeof(caId), spkiDer.data, spkiDer.dataLen,
        minSer, maxSer, false, true, true, true, false));

    static const char kValidSubtreeJson[] =
        "{\"ca_id_hex\":\"82db4e030103\",\"log_number\":1,\"start\":0,\"end\":4,"
        "\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}";
    static const char kBadSubtreeJson[] = "{\"start\":0,";
    ASSERT_TRUE(AppWriteBytesToFile(validJsonPath, kValidSubtreeJson, strlen(kValidSubtreeJson)));
    ASSERT_TRUE(AppWriteBytesToFile(badJsonPath, kBadSubtreeJson, strlen(kBadSubtreeJson)));

    /* 1. Valid MTC CA + matching/mismatching --mtc_ca_id */
    cfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(cfg != NULL);
    ASSERT_EQ(ConfigureMtcClient(cfg, validCaPath, NULL, NULL, NULL, NULL), HITLS_APP_SUCCESS);
    ASSERT_EQ(ConfigureMtcClient(cfg, validCaPath, NULL, NULL, "82db4e030103", validJsonPath), HITLS_APP_SUCCESS);
    ASSERT_NE(ConfigureMtcClient(cfg, validCaPath, NULL, NULL, "82db4e030104", NULL), HITLS_APP_SUCCESS);

    /* 2. All 5 malformed MTC CA certs MUST fail and MUST NOT fall back to X.509 */
    const char *badMtcCas[] = {
        nonCritCaPath, badSerialCaPath, noKcsCaPath, unsignedNoExtPath, rdnaNoExtPath
    };
    for (uint32_t i = 0; i < sizeof(badMtcCas) / sizeof(badMtcCas[0]); i++) {
        HITLS_Config *badCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(badCfg != NULL);
        int32_t ret = ConfigureMtcClient(badCfg, badMtcCas[i], NULL, NULL, NULL, NULL);
        HITLS_CFG_FreeConfig(badCfg);
        ASSERT_NE(ret, HITLS_APP_SUCCESS);
    }

    /* 3. Ordinary X.509 CAs (including Authority Key Identifier last) and client cert/key succeed without
     *    leaking probe errors or altering caller marks across fresh/empty/top-marked/unmarked-above-marked
     *    distinct-sentinel layouts; ordinary X.509 CA + bad JSON fails */
    {
        static const char kAkiLastCa[] = "../testdata/cert/chain/akiski_suite/ca_cert.pem";
        struct {
            const char *caFile;
            const char *certFile;
            const char *keyFile;
            const char *caIdHex;
        } markCases[] = {
            {TLS_AUTH_CA, NULL, NULL, NULL},
            {kAkiLastCa, NULL, NULL, NULL},
            {kAkiLastCa, TLS_AUTH_CLIENT_CERT, TLS_AUTH_CLIENT_KEY, NULL},
            {rawPubPath, NULL, NULL, "82db4e030103"},
        };
        for (uint32_t i = 0; i < sizeof(markCases) / sizeof(markCases[0]); i++) {
            HITLS_CFG_FreeConfig(cfg);
            cfg = HITLS_CFG_NewTLS13Config();
            ASSERT_TRUE(cfg != NULL);
#ifdef HITLS_BSL_ERR
            /* Fresh thread (no stack) */
            BSL_ERR_RemoveErrorStack(false);
            ASSERT_EQ(ConfigureMtcClient(cfg, markCases[i].caFile, markCases[i].certFile,
                markCases[i].keyFile, markCases[i].caIdHex, NULL), HITLS_APP_SUCCESS);
            ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
            /* Empty stack */
            BSL_ERR_ClearError();
            ASSERT_EQ(ConfigureMtcClient(cfg, markCases[i].caFile, markCases[i].certFile,
                markCases[i].keyFile, markCases[i].caIdHex, NULL), HITLS_APP_SUCCESS);
            ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
            /* Layout 1: marked sentinel directly on top */
            BSL_ERR_ClearError();
            BSL_ERR_PushError(HITLS_INTERNAL_EXCEPTION, __FILE__, __LINE__);
            ASSERT_EQ(BSL_ERR_SetMark(), BSL_SUCCESS);
            ASSERT_EQ(ConfigureMtcClient(cfg, markCases[i].caFile, markCases[i].certFile,
                markCases[i].keyFile, markCases[i].caIdHex, NULL), HITLS_APP_SUCCESS);
            ASSERT_EQ(BSL_ERR_PeekLastError(), HITLS_INTERNAL_EXCEPTION);
            BSL_ERR_PushError(HITLS_INVALID_INPUT, __FILE__, __LINE__);
            ASSERT_EQ(BSL_ERR_PopToMark(), BSL_SUCCESS);
            ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_INTERNAL_EXCEPTION);
            ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
            /* Layout 2: unmarked distinct sentinel above marked sentinel (neither lost nor falsely marked) */
            BSL_ERR_ClearError();
            BSL_ERR_PushError(HITLS_INTERNAL_EXCEPTION, __FILE__, __LINE__);
            ASSERT_EQ(BSL_ERR_SetMark(), BSL_SUCCESS);
            BSL_ERR_PushError(HITLS_INVALID_INPUT, __FILE__, __LINE__);
            ASSERT_EQ(ConfigureMtcClient(cfg, markCases[i].caFile, markCases[i].certFile,
                markCases[i].keyFile, markCases[i].caIdHex, NULL), HITLS_APP_SUCCESS);
            ASSERT_EQ(BSL_ERR_PeekLastError(), HITLS_INVALID_INPUT);
            ASSERT_EQ(BSL_ERR_PopToMark(), BSL_SUCCESS);
            ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_INTERNAL_EXCEPTION);
            ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
            /* Full ring-buffer stack (depth 20: marked sentinel + 19 additional errors) must not evict the mark */
            BSL_ERR_ClearError();
            BSL_ERR_PushError(HITLS_INTERNAL_EXCEPTION, __FILE__, __LINE__);
            ASSERT_EQ(BSL_ERR_SetMark(), BSL_SUCCESS);
            for (uint32_t d = 0; d < 19u; d++) {
                BSL_ERR_PushError(HITLS_INVALID_INPUT, __FILE__, __LINE__);
            }
            ASSERT_EQ(ConfigureMtcClient(cfg, markCases[i].caFile, markCases[i].certFile,
                markCases[i].keyFile, markCases[i].caIdHex, NULL), HITLS_APP_SUCCESS);
            ASSERT_EQ(BSL_ERR_PeekLastError(), HITLS_INVALID_INPUT);
            ASSERT_EQ(BSL_ERR_PopToMark(), BSL_SUCCESS);
            ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_INTERNAL_EXCEPTION);
            ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
#else
            ASSERT_EQ(ConfigureMtcClient(cfg, markCases[i].caFile, markCases[i].certFile,
                markCases[i].keyFile, markCases[i].caIdHex, NULL), HITLS_APP_SUCCESS);
#endif
        }
#ifdef HITLS_BSL_ERR
        /* Full ring-buffer stack tests for CRYPT_ENCDEC_UNKNOW on both PEM and DER raw Ed25519 pubkey */
        CRYPT_EAL_PkeyCtx *unkPubKey = NULL;
        BSL_ERR_ClearError();
        BSL_ERR_PushError(HITLS_INTERNAL_EXCEPTION, __FILE__, __LINE__);
        ASSERT_EQ(BSL_ERR_SetMark(), BSL_SUCCESS);
        for (uint32_t d = 0; d < 19u; d++) {
            BSL_ERR_PushError(HITLS_INVALID_INPUT, __FILE__, __LINE__);
        }
        ASSERT_EQ(CRYPT_EAL_DecodeFileKey(BSL_FORMAT_PEM, CRYPT_ENCDEC_UNKNOW, rawPubPath,
            NULL, 0, &unkPubKey), CRYPT_SUCCESS);
        CRYPT_EAL_PkeyFreeCtx(unkPubKey);
        unkPubKey = NULL;
        ASSERT_EQ(BSL_ERR_PeekLastError(), HITLS_INVALID_INPUT);
        ASSERT_EQ(BSL_ERR_PopToMark(), BSL_SUCCESS);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_INTERNAL_EXCEPTION);
        ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);

        BSL_ERR_ClearError();
        BSL_ERR_PushError(HITLS_INTERNAL_EXCEPTION, __FILE__, __LINE__);
        ASSERT_EQ(BSL_ERR_SetMark(), BSL_SUCCESS);
        for (uint32_t d = 0; d < 19u; d++) {
            BSL_ERR_PushError(HITLS_INVALID_INPUT, __FILE__, __LINE__);
        }
        ASSERT_EQ(CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_ASN1, CRYPT_ENCDEC_UNKNOW, &spkiDer,
            NULL, 0, &unkPubKey), CRYPT_SUCCESS);
        CRYPT_EAL_PkeyFreeCtx(unkPubKey);
        unkPubKey = NULL;
        ASSERT_EQ(BSL_ERR_PeekLastError(), HITLS_INVALID_INPUT);
        ASSERT_EQ(BSL_ERR_PopToMark(), BSL_SUCCESS);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_INTERNAL_EXCEPTION);
        ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
#endif
    }
    ASSERT_NE(ConfigureMtcClient(cfg, TLS_AUTH_CA, NULL, NULL, NULL, badJsonPath), HITLS_APP_SUCCESS);

    /* 4. Raw Ed25519 pubkey requires valid canonical --mtc_ca_id; ca_id-only + subtree succeeds */
    HITLS_CFG_FreeConfig(cfg);
    cfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(cfg != NULL);
    ASSERT_NE(ConfigureMtcClient(cfg, rawPubPath, NULL, NULL, NULL, NULL), HITLS_APP_SUCCESS);
    ASSERT_NE(ConfigureMtcClient(cfg, rawPubPath, NULL, NULL, "8001", NULL), HITLS_APP_SUCCESS);
    ASSERT_EQ(ConfigureMtcClient(cfg, NULL, NULL, NULL, "82db4e030103", validJsonPath), HITLS_APP_SUCCESS);

    /* 5. Ownership & atomic snapshot lifecycle verified via real TLS 1.3 MTC verification handshake */
    uint8_t leafRootHash[32] = {0};
    uint32_t leafRootHashLen = sizeof(leafRootHash);
    char leafRootHex[65] = {0};
    char subtreeJsonBuf[256] = {0};

    ASSERT_TRUE(snprintf(certASubtreeJsonPath, sizeof(certASubtreeJsonPath), "%s/certA_subtree.json", tmpDir) > 0);
    ASSERT_TRUE(snprintf(certBSubtreeJsonPath, sizeof(certBSubtreeJsonPath), "%s/certB_subtree.json", tmpDir) > 0);
    ASSERT_TRUE(AppBuildVerifiableLandmarkMtcCert(caId, sizeof(caId), &leafMtcCert, &leafMtcKey,
        leafRootHash, &leafRootHashLen));
    AppMtcBytesToHex(leafRootHash, leafRootHashLen, leafRootHex);

    ASSERT_TRUE(snprintf(subtreeJsonBuf, sizeof(subtreeJsonBuf),
        "{\"ca_id_hex\":\"82db4e030103\",\"log_number\":1,\"start\":0,\"end\":1,\"root_hash_hex\":\"%s\"}",
        leafRootHex) > 0);
    ASSERT_TRUE(AppWriteBytesToFile(certASubtreeJsonPath, subtreeJsonBuf, strlen(subtreeJsonBuf)));
    ASSERT_TRUE(snprintf(subtreeJsonBuf, sizeof(subtreeJsonBuf),
        "{\"ca_id_hex\":\"82db4e030104\",\"log_number\":1,\"start\":0,\"end\":1,\"root_hash_hex\":\"%s\"}",
        leafRootHex) > 0);
    ASSERT_TRUE(AppWriteBytesToFile(certBSubtreeJsonPath, subtreeJsonBuf, strlen(subtreeJsonBuf)));

    srvVerifyCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(srvVerifyCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(srvVerifyCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(srvVerifyCfg, false), HITLS_SUCCESS);
    static const uint8_t lmAnchor1[] = {0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x01u, 0x01u, 0x01u};
    static const uint8_t lmPat1[] = {
        0x82u, 0xdbu, 0x4eu, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x03u, 0x01u, 0x01u, 0x03u, 0x03u,
        0x02u, 0x02u, 0x01u, 0x01u, 0x01u, 0x80u
    };
    static const uint8_t clientReqLm1[] = {0x09u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x02u, 0x01u, 0x01u};
    uint8_t props1[128] = {0};
    uint32_t props1Len = AppMtcBuildPropsWire(lmAnchor1, sizeof(lmAnchor1), lmPat1, sizeof(lmPat1),
        false, props1, sizeof(props1));
    ASSERT_TRUE(props1Len > 0u);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(srvVerifyCfg, HITLS_MTC_CERT_MODE_LANDMARK,
        leafMtcCert, leafMtcKey, props1, props1Len, true), HITLS_SUCCESS);

    HITLS_CFG_FreeConfig(cfg);
    cfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(cfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, clientReqLm1, sizeof(clientReqLm1)), HITLS_SUCCESS);

    /* Attach valid trust snapshot via ConfigureMtcClient and verify real MTC handshake succeeds */
    ASSERT_EQ(ConfigureMtcClient(cfg, NULL, NULL, NULL, "82db4e030103", certASubtreeJsonPath), HITLS_APP_SUCCESS);
    ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, cfg, NULL, NULL, NULL, 0, NULL), 0);

    /* Early failure (malformed MTC CA) preserves previous snapshot -> verified handshake still succeeds */
    ASSERT_NE(ConfigureMtcClient(cfg, nonCritCaPath, NULL, NULL, NULL, NULL), HITLS_APP_SUCCESS);
    ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, cfg, NULL, NULL, NULL, 0, NULL), 0);

    /* Late failure (valid replacement trust store B, but missing client cert or mismatched cert/key)
     * MUST NOT publish store B -> previous snapshot A remains active and verified handshake still succeeds */
    ASSERT_NE(ConfigureMtcClient(cfg, NULL, "/tmp/hitls_nonexistent_client_cert.pem", NULL,
        "82db4e030104", certBSubtreeJsonPath), HITLS_APP_SUCCESS);
    ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, cfg, NULL, NULL, NULL, 0, NULL), 0);

    ASSERT_NE(ConfigureMtcClient(cfg, NULL, TLS_AUTH_CLIENT_CERT, TLS_AUTH_SERVER_KEY,
        "82db4e030104", certBSubtreeJsonPath), HITLS_APP_SUCCESS);
    ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, cfg, NULL, NULL, NULL, 0, NULL), 0);

    /* Stage 2 preserves caller provider & password callback: encrypted key succeeds with caller callback
     * and fails cleanly with wrong password without replacing snapshot A */
#ifdef UT_APP_MTC_ENC_KEY_DEPS
    {
        static const char kEncKeyPath[] = "../testdata/cert/asn1/rsa2048key_pkcs8_enc.pem";
        pwdLibCtx = CRYPT_EAL_LibCtxNew();
        ASSERT_TRUE(pwdLibCtx != NULL);
        ASSERT_EQ(CRYPT_EAL_ProviderLoad(pwdLibCtx, BSL_SAL_LIB_FMT_OFF, "default", NULL, NULL), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_EAL_ProviderRandInitCtx(pwdLibCtx, UT_APP_TEST_RAND_ALG, "provider=default", NULL, 0, NULL),
            CRYPT_SUCCESS);
        pwdCfg = HITLS_CFG_ProviderNewTLS13Config(pwdLibCtx, "provider=default");
        ASSERT_TRUE(pwdCfg != NULL);
        ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(pwdCfg, false), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(pwdCfg, clientReqLm1, sizeof(clientReqLm1)), HITLS_SUCCESS);
        AppTestPwdState pwdState = { .pwd = "1234", .calls = 0 };
        ASSERT_EQ(HITLS_CFG_SetDefaultPasswordCb(pwdCfg, AppTestPasswordCb), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetDefaultPasswordCbUserdata(pwdCfg, &pwdState), HITLS_SUCCESS);
        ASSERT_EQ(ConfigureMtcClient(pwdCfg, NULL, NULL, kEncKeyPath,
            "82db4e030103", certASubtreeJsonPath), HITLS_APP_SUCCESS);
        ASSERT_EQ(pwdState.calls, 1u);
        ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, pwdCfg, NULL, NULL, NULL, 0, NULL), 0);
        pwdState.pwd = "wrong";
        ASSERT_NE(ConfigureMtcClient(pwdCfg, NULL, NULL, kEncKeyPath,
            "82db4e030104", certBSubtreeJsonPath), HITLS_APP_SUCCESS);
        ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, pwdCfg, NULL, NULL, NULL, 0, NULL), 0);
        HITLS_CFG_FreeConfig(pwdCfg);
        pwdCfg = NULL;
        CRYPT_EAL_LibCtxFree(pwdLibCtx);
        pwdLibCtx = NULL;
    }
#endif

    /* Stage 2 MTC client cert support, explicit NULL security callback preservation,
     * depth-20 RSA pair replacement error-stack isolation, and full CA bundle validation */
    {
        /* 6a. MTC client cert + key succeeds through Stage 2 staging */
        auxCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(auxCfg != NULL);
        ASSERT_EQ(ConfigureMtcClient(auxCfg, NULL, "../testdata/cert/mtc/standalone_mtc.pem",
            "../testdata/cert/mtc/mtc_server.key", NULL, NULL), HITLS_APP_SUCCESS);
        HITLS_CFG_FreeConfig(auxCfg);
        auxCfg = NULL;

#ifdef HITLS_TLS_FEATURE_SECURITY
        /* 6b. Explicitly NULL security callback at level 5 is preserved on stageCfg */
        auxCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(auxCfg != NULL);
        ASSERT_EQ(HITLS_CFG_SetSecurityLevel(auxCfg, HITLS_SECURITY_LEVEL_FIVE), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetSecurityCb(auxCfg, NULL), HITLS_SUCCESS);
        ASSERT_EQ(ConfigureMtcClient(auxCfg, NULL, TLS_AUTH_CLIENT_CERT, TLS_AUTH_CLIENT_KEY, NULL, NULL),
            HITLS_APP_SUCCESS);
        HITLS_CFG_FreeConfig(auxCfg);
        auxCfg = NULL;
#endif

        /* 6c. Replacing an existing RSA server pair with an RSA client pair neither leaks errors
         *     nor evicts a caller mark at full depth 20 */
        auxCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(auxCfg != NULL);
        ASSERT_EQ(HITLS_CFG_LoadCertFile(auxCfg, TLS_AUTH_SERVER_CERT, TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_LoadKeyFile(auxCfg, TLS_AUTH_SERVER_KEY, TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
        BSL_ERR_PushError(HITLS_INTERNAL_EXCEPTION, __FILE__, __LINE__);
        ASSERT_EQ(BSL_ERR_SetMark(), BSL_SUCCESS);
        for (uint32_t d = 0; d < 19u; d++) {
            BSL_ERR_PushError(HITLS_INVALID_INPUT, __FILE__, __LINE__);
        }
#endif
        ASSERT_EQ(ConfigureMtcClient(auxCfg, NULL, TLS_AUTH_CLIENT_CERT, TLS_AUTH_CLIENT_KEY, NULL, NULL),
            HITLS_APP_SUCCESS);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_PeekLastError(), HITLS_INVALID_INPUT);
        ASSERT_EQ(BSL_ERR_PopToMark(), BSL_SUCCESS);
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_INTERNAL_EXCEPTION);
        ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
        /* Also check fresh stack replacement back to server pair leaves zero leaked errors */
        BSL_ERR_RemoveErrorStack(false);
#endif
        ASSERT_EQ(ConfigureMtcClient(auxCfg, NULL, TLS_AUTH_SERVER_CERT, TLS_AUTH_SERVER_KEY, NULL, NULL),
            HITLS_APP_SUCCESS);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
#endif

        /* 6c2. Key-only (EC key) and cert-only (mismatched RSA or EC cert) updates over an active RSA pair
         *      MUST fail before publishing replacement trust store B, keeping both RSA pair and snapshot A intact */
        ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(auxCfg, false), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(auxCfg, clientReqLm1, sizeof(clientReqLm1)), HITLS_SUCCESS);
        ASSERT_EQ(ConfigureMtcClient(auxCfg, NULL, NULL, NULL, "82db4e030103", certASubtreeJsonPath),
            HITLS_APP_SUCCESS);
        ASSERT_NE(ConfigureMtcClient(auxCfg, NULL, NULL,
            "../testdata/tls/certificate/pem/ecdsa_sha256/client.key.pem",
            "82db4e030104", certBSubtreeJsonPath), HITLS_APP_SUCCESS);
        ASSERT_EQ(HITLS_CFG_CheckPrivateKey(auxCfg), HITLS_SUCCESS);
        ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);
        ASSERT_NE(ConfigureMtcClient(auxCfg, NULL, TLS_AUTH_CLIENT_CERT, NULL,
            "82db4e030104", certBSubtreeJsonPath), HITLS_APP_SUCCESS);
        ASSERT_EQ(HITLS_CFG_CheckPrivateKey(auxCfg), HITLS_SUCCESS);
        ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);
        ASSERT_NE(ConfigureMtcClient(auxCfg, NULL,
            "../testdata/tls/certificate/pem/ecdsa_sha256/client.pem", NULL,
            "82db4e030104", certBSubtreeJsonPath), HITLS_APP_SUCCESS);
        ASSERT_EQ(HITLS_CFG_CheckPrivateKey(auxCfg), HITLS_SUCCESS);
        ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);

        /* 6c3. Atomic live replacement under injected final setter failures: replacing the active RSA server
         *      pair + snapshot A with RSA client pair + snapshot B MUST preserve both the original RSA key/cert
         *      pair and snapshot A if SetPrivateKey, SetCertificate, or SetMtcTrustStore fails in Stage 3 */
        {
            HITLS_CERT_X509 *origCert = HITLS_CFG_GetCertificate(auxCfg);
            HITLS_CERT_Key *origKey = HITLS_CFG_GetPrivateKey(auxCfg);
            ASSERT_TRUE(origCert != NULL && origKey != NULL);

            STUB_REPLACE(HITLS_CFG_SetPrivateKey, StubFailSetPrivKey);
            int32_t keyFailRet = ConfigureMtcClient(auxCfg, NULL, TLS_AUTH_CLIENT_CERT, TLS_AUTH_CLIENT_KEY,
                "82db4e030104", certBSubtreeJsonPath);
            STUB_RESTORE(HITLS_CFG_SetPrivateKey);
            ASSERT_EQ(keyFailRet, HITLS_MEMALLOC_FAIL);
            ASSERT_TRUE(HITLS_CFG_GetCertificate(auxCfg) == origCert);
            ASSERT_TRUE(HITLS_CFG_GetPrivateKey(auxCfg) == origKey);
            ASSERT_EQ(HITLS_CFG_CheckPrivateKey(auxCfg), HITLS_SUCCESS);
            ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);

            STUB_REPLACE(HITLS_CFG_SetCertificate, StubFailSetCert);
            int32_t certFailRet = ConfigureMtcClient(auxCfg, NULL, TLS_AUTH_CLIENT_CERT, TLS_AUTH_CLIENT_KEY,
                "82db4e030104", certBSubtreeJsonPath);
            STUB_RESTORE(HITLS_CFG_SetCertificate);
            ASSERT_EQ(certFailRet, HITLS_MEMALLOC_FAIL);
            ASSERT_TRUE(HITLS_CFG_GetCertificate(auxCfg) == origCert);
            ASSERT_TRUE(HITLS_CFG_GetPrivateKey(auxCfg) == origKey);
            ASSERT_EQ(HITLS_CFG_CheckPrivateKey(auxCfg), HITLS_SUCCESS);
            ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);

            STUB_REPLACE(HITLS_CFG_SetMtcTrustStore, StubFailSetMtcTrustStore);
            int32_t storeFailRet = ConfigureMtcClient(auxCfg, NULL, TLS_AUTH_CLIENT_CERT, TLS_AUTH_CLIENT_KEY,
                "82db4e030104", certBSubtreeJsonPath);
            STUB_RESTORE(HITLS_CFG_SetMtcTrustStore);
            ASSERT_EQ(storeFailRet, HITLS_MEMALLOC_FAIL);
            ASSERT_TRUE(HITLS_CFG_GetCertificate(auxCfg) == origCert);
            ASSERT_TRUE(HITLS_CFG_GetPrivateKey(auxCfg) == origKey);
            ASSERT_EQ(HITLS_CFG_CheckPrivateKey(auxCfg), HITLS_SUCCESS);
            ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);

            /* 6c4. X.509 CA bundle rollback isolation: failing on 2nd CA insert (real non-CA leaf cert OR
             *      injected 2nd HITLS_CFG_AddCertToStore failure) MUST NOT leak the 1st CA into live config
             *      and MUST push HITLS_X509_ERR_CERT_NOT_CA (0x04010001) exactly once */
            ASSERT_TRUE(snprintf(caThenNonCaBundlePath, sizeof(caThenNonCaBundlePath),
                "%s/ca_then_nonca_bundle.pem", tmpDir) > 0);
            ASSERT_TRUE(snprintf(twoX509CaBundlePath, sizeof(twoX509CaBundlePath),
                "%s/two_x509_ca_bundle.pem", tmpDir) > 0);

            uint32_t xLenA = 0, xLenB = 0;
            ASSERT_EQ(BSL_SAL_ReadFile(TLS_AUTH_CA, &tmpBufA, &xLenA), BSL_SUCCESS);
            ASSERT_EQ(BSL_SAL_ReadFile(TLS_AUTH_SERVER_CERT, &tmpBufB, &xLenB), BSL_SUCCESS);
            tmpCombined = (uint8_t *)BSL_SAL_Malloc(xLenA + xLenB + 1u);
            ASSERT_TRUE(tmpCombined != NULL);
            (void)memcpy(tmpCombined, tmpBufA, xLenA);
            tmpCombined[xLenA] = '\n';
            (void)memcpy(tmpCombined + xLenA + 1u, tmpBufB, xLenB);
            ASSERT_TRUE(AppWriteBytesToFile(caThenNonCaBundlePath, tmpCombined, xLenA + xLenB + 1u));
            BSL_SAL_FREE(tmpCombined);
            BSL_SAL_FREE(tmpBufB);

            ASSERT_EQ(BSL_SAL_ReadFile("../testdata/tls/certificate/pem/ecdsa_sha256/ca.pem",
                &tmpBufB, &xLenB), BSL_SUCCESS);
            tmpCombined = (uint8_t *)BSL_SAL_Malloc(xLenA + xLenB + 1u);
            ASSERT_TRUE(tmpCombined != NULL);
            (void)memcpy(tmpCombined, tmpBufA, xLenA);
            tmpCombined[xLenA] = '\n';
            (void)memcpy(tmpCombined + xLenA + 1u, tmpBufB, xLenB);
            ASSERT_TRUE(AppWriteBytesToFile(twoX509CaBundlePath, tmpCombined, xLenA + xLenB + 1u));
            BSL_SAL_FREE(tmpCombined);
            BSL_SAL_FREE(tmpBufB);
            BSL_SAL_FREE(tmpBufA);

            x509SrvCfg = HITLS_CFG_NewTLS13Config();
            ASSERT_TRUE(x509SrvCfg != NULL);
            ASSERT_EQ(HITLS_CFG_LoadCertFile(x509SrvCfg, TLS_AUTH_SERVER_CERT, TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
            ASSERT_EQ(HITLS_CFG_LoadKeyFile(x509SrvCfg, TLS_AUTH_SERVER_KEY, TLS_PARSE_FORMAT_PEM), HITLS_SUCCESS);
            {
                HITLS_X509_Cert *interCert = NULL;
                ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, TLS_AUTH_INTER_CA, &interCert), HITLS_PKI_SUCCESS);
                int32_t chainRet = HITLS_CFG_AddChainCert(x509SrvCfg, interCert, true);
                HITLS_X509_CertFree(interCert);
                ASSERT_EQ(chainRet, HITLS_SUCCESS);
            }

            /* Case A: [rsa ca.pem, rsa server.pem (non-CA)] -> single 0x04010001 push, ca.pem NOT leaked */
#ifdef HITLS_BSL_ERR
            BSL_ERR_ClearError();
#endif
            int32_t nonCaRet = ConfigureMtcClient(auxCfg, caThenNonCaBundlePath, NULL, NULL, NULL, NULL);
            ASSERT_EQ(nonCaRet, HITLS_X509_ERR_CERT_NOT_CA);
#ifdef HITLS_BSL_ERR
            ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_X509_ERR_CERT_NOT_CA);
            ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
            ASSERT_TRUE(HITLS_CFG_GetCertificate(auxCfg) == origCert);
            ASSERT_TRUE(HITLS_CFG_GetPrivateKey(auxCfg) == origKey);
            ASSERT_EQ(HITLS_CFG_CheckPrivateKey(auxCfg), HITLS_SUCCESS);
            ASSERT_NE(RunSingleMtcHandshake(x509SrvCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);
            ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);

            /* Case B: [rsa ca.pem, ecdsa ca.pem] with injected 2nd AddCertToStore failure -> ca.pem NOT leaked */
            g_addCertToStoreCalls = 0;
            STUB_REPLACE(HITLS_CFG_AddCertToStore, StubFailSecondAddCertToStore);
            int32_t secondAddFailRet = ConfigureMtcClient(auxCfg, twoX509CaBundlePath,
                TLS_AUTH_CLIENT_CERT, TLS_AUTH_CLIENT_KEY, "82db4e030104", certBSubtreeJsonPath);
            STUB_RESTORE(HITLS_CFG_AddCertToStore);
            ASSERT_EQ(g_addCertToStoreCalls, 2u);
            ASSERT_EQ(secondAddFailRet, HITLS_MEMALLOC_FAIL);
            ASSERT_TRUE(HITLS_CFG_GetCertificate(auxCfg) == origCert);
            ASSERT_TRUE(HITLS_CFG_GetPrivateKey(auxCfg) == origKey);
            ASSERT_EQ(HITLS_CFG_CheckPrivateKey(auxCfg), HITLS_SUCCESS);
            ASSERT_NE(RunSingleMtcHandshake(x509SrvCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);
            ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);

            /* Positive control: committing rsa ca.pem succeeds and enables X.509 verification */
            ASSERT_EQ(ConfigureMtcClient(auxCfg, TLS_AUTH_CA, NULL, NULL, NULL, NULL), HITLS_APP_SUCCESS);
            ASSERT_EQ(RunSingleMtcHandshake(x509SrvCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);
            HITLS_CFG_FreeConfig(x509SrvCfg);
            x509SrvCfg = NULL;
        }
        HITLS_CFG_FreeConfig(auxCfg);
        auxCfg = NULL;

        /* 6d. Entire CA bundle is validated: X.509 CA followed by malformed MTC CA or malformed later PEM
         *     block MUST fail; X.509 CA followed by valid MTC CA succeeds and validates --mtc_ca_id */
        ASSERT_TRUE(snprintf(badMtcBundlePath, sizeof(badMtcBundlePath), "%s/bad_mtc_bundle.pem", tmpDir) > 0);
        ASSERT_TRUE(snprintf(badPemBundlePath, sizeof(badPemBundlePath), "%s/bad_pem_bundle.pem", tmpDir) > 0);
        ASSERT_TRUE(snprintf(truncPemBundlePath, sizeof(truncPemBundlePath), "%s/trunc_pem_bundle.pem", tmpDir) > 0);
        ASSERT_TRUE(snprintf(badDerBundlePath, sizeof(badDerBundlePath), "%s/bad_der_bundle.pem", tmpDir) > 0);
        ASSERT_TRUE(snprintf(badTimeCertPath, sizeof(badTimeCertPath), "%s/bad_time_cert.pem", tmpDir) > 0);
        ASSERT_TRUE(snprintf(badTimeBundlePath, sizeof(badTimeBundlePath), "%s/bad_time_bundle.pem", tmpDir) > 0);
        ASSERT_TRUE(snprintf(badIssuerCertPath, sizeof(badIssuerCertPath), "%s/bad_issuer_cert.pem", tmpDir) > 0);
        ASSERT_TRUE(snprintf(badIssuerBundlePath, sizeof(badIssuerBundlePath), "%s/bad_issuer_bundle.pem", tmpDir) > 0);
        ASSERT_TRUE(snprintf(validHybridBundlePath, sizeof(validHybridBundlePath),
            "%s/valid_hybrid_bundle.pem", tmpDir) > 0);

        uint32_t lenA = 0, lenB = 0;
        ASSERT_EQ(BSL_SAL_ReadFile(TLS_AUTH_CA, &tmpBufA, &lenA), BSL_SUCCESS);

        ASSERT_EQ(BSL_SAL_ReadFile(nonCritCaPath, &tmpBufB, &lenB), BSL_SUCCESS);
        tmpCombined = (uint8_t *)BSL_SAL_Malloc(lenA + lenB + 1u);
        ASSERT_TRUE(tmpCombined != NULL);
        (void)memcpy(tmpCombined, tmpBufA, lenA);
        tmpCombined[lenA] = '\n';
        (void)memcpy(tmpCombined + lenA + 1u, tmpBufB, lenB);
        ASSERT_TRUE(AppWriteBytesToFile(badMtcBundlePath, tmpCombined, lenA + lenB + 1u));
        BSL_SAL_FREE(tmpCombined);
        BSL_SAL_FREE(tmpBufB);

        static const char kBadSecondPem[] =
            "\n-----BEGIN CERTIFICATE-----\n@@@invalid@@@\n-----END CERTIFICATE-----\n";
        tmpCombined = (uint8_t *)BSL_SAL_Malloc(lenA + sizeof(kBadSecondPem) - 1u);
        ASSERT_TRUE(tmpCombined != NULL);
        (void)memcpy(tmpCombined, tmpBufA, lenA);
        (void)memcpy(tmpCombined + lenA, kBadSecondPem, sizeof(kBadSecondPem) - 1u);
        ASSERT_TRUE(AppWriteBytesToFile(badPemBundlePath, tmpCombined, lenA + sizeof(kBadSecondPem) - 1u));
        BSL_SAL_FREE(tmpCombined);

        static const char kTruncSecondPem[] =
            "\n-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA";
        tmpCombined = (uint8_t *)BSL_SAL_Malloc(lenA + sizeof(kTruncSecondPem) - 1u);
        ASSERT_TRUE(tmpCombined != NULL);
        (void)memcpy(tmpCombined, tmpBufA, lenA);
        (void)memcpy(tmpCombined + lenA, kTruncSecondPem, sizeof(kTruncSecondPem) - 1u);
        ASSERT_TRUE(AppWriteBytesToFile(truncPemBundlePath, tmpCombined, lenA + sizeof(kTruncSecondPem) - 1u));
        BSL_SAL_FREE(tmpCombined);

        static const char kBadDerSecondPem[] =
            "\n-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
        tmpCombined = (uint8_t *)BSL_SAL_Malloc(lenA + sizeof(kBadDerSecondPem) - 1u);
        ASSERT_TRUE(tmpCombined != NULL);
        (void)memcpy(tmpCombined, tmpBufA, lenA);
        (void)memcpy(tmpCombined + lenA, kBadDerSecondPem, sizeof(kBadDerSecondPem) - 1u);
        ASSERT_TRUE(AppWriteBytesToFile(badDerBundlePath, tmpCombined, lenA + sizeof(kBadDerSecondPem) - 1u));
        BSL_SAL_FREE(tmpCombined);

        ASSERT_TRUE(AppBuildTestMtcCaPemEx(badTimeCertPath, caId, sizeof(caId), spkiDer.data, spkiDer.dataLen,
            minSer, maxSer, true, true, true, true, true, true, false));
        ASSERT_EQ(BSL_SAL_ReadFile(badTimeCertPath, &tmpBufB, &lenB), BSL_SUCCESS);
        tmpCombined = (uint8_t *)BSL_SAL_Malloc(lenA + lenB + 1u);
        ASSERT_TRUE(tmpCombined != NULL);
        (void)memcpy(tmpCombined, tmpBufA, lenA);
        tmpCombined[lenA] = '\n';
        (void)memcpy(tmpCombined + lenA + 1u, tmpBufB, lenB);
        ASSERT_TRUE(AppWriteBytesToFile(badTimeBundlePath, tmpCombined, lenA + lenB + 1u));
        BSL_SAL_FREE(tmpCombined);
        BSL_SAL_FREE(tmpBufB);

        ASSERT_TRUE(AppBuildTestMtcCaPemEx(badIssuerCertPath, caId, sizeof(caId), spkiDer.data, spkiDer.dataLen,
            minSer, maxSer, true, true, true, false, true, false, true));
        ASSERT_EQ(BSL_SAL_ReadFile(badIssuerCertPath, &tmpBufB, &lenB), BSL_SUCCESS);
        tmpCombined = (uint8_t *)BSL_SAL_Malloc(lenA + lenB + 1u);
        ASSERT_TRUE(tmpCombined != NULL);
        (void)memcpy(tmpCombined, tmpBufA, lenA);
        tmpCombined[lenA] = '\n';
        (void)memcpy(tmpCombined + lenA + 1u, tmpBufB, lenB);
        ASSERT_TRUE(AppWriteBytesToFile(badIssuerBundlePath, tmpCombined, lenA + lenB + 1u));
        BSL_SAL_FREE(tmpCombined);
        BSL_SAL_FREE(tmpBufB);

        ASSERT_EQ(BSL_SAL_ReadFile(validCaPath, &tmpBufB, &lenB), BSL_SUCCESS);
        tmpCombined = (uint8_t *)BSL_SAL_Malloc(lenA + lenB + 1u);
        ASSERT_TRUE(tmpCombined != NULL);
        (void)memcpy(tmpCombined, tmpBufA, lenA);
        tmpCombined[lenA] = '\n';
        (void)memcpy(tmpCombined + lenA + 1u, tmpBufB, lenB);
        ASSERT_TRUE(AppWriteBytesToFile(validHybridBundlePath, tmpCombined, lenA + lenB + 1u));
        BSL_SAL_FREE(tmpCombined);
        BSL_SAL_FREE(tmpBufB);
        BSL_SAL_FREE(tmpBufA);

        auxCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(auxCfg != NULL);
        ASSERT_NE(ConfigureMtcClient(auxCfg, badMtcBundlePath, NULL, NULL, NULL, NULL), HITLS_APP_SUCCESS);

        /* Verify single-push error-stack discipline (no duplicate pushes) on bad base64, truncated PEM,
         * valid-Base64 invalid-DER second cert (MAA=), and malformed PUBLIC KEY PEM */
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t badPemRet = HITLS_X509_CertParseBundleFile(BSL_FORMAT_PEM, badPemBundlePath, &bundleList);
        ASSERT_NE(badPemRet, HITLS_PKI_SUCCESS);
        ASSERT_TRUE(bundleList == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), badPemRet);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
        ASSERT_NE(ConfigureMtcClient(auxCfg, badPemBundlePath, NULL, NULL, NULL, NULL), HITLS_APP_SUCCESS);

#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t truncRet = HITLS_X509_CertParseBundleFile(BSL_FORMAT_PEM, truncPemBundlePath, &bundleList);
        ASSERT_EQ(truncRet, BSL_PEM_INVALID);
        ASSERT_TRUE(bundleList == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_PEM_INVALID);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
        ASSERT_NE(ConfigureMtcClient(auxCfg, truncPemBundlePath, NULL, NULL, NULL, NULL), HITLS_APP_SUCCESS);

#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t badDerRet = HITLS_X509_CertParseBundleFile(BSL_FORMAT_PEM, badDerBundlePath, &bundleList);
        ASSERT_NE(badDerRet, HITLS_PKI_SUCCESS);
        ASSERT_TRUE(bundleList == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), badDerRet);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
        ASSERT_NE(ConfigureMtcClient(auxCfg, badDerBundlePath, NULL, NULL, NULL, NULL), HITLS_APP_SUCCESS);

        {
            static const char kBadPubKeyPem[] =
                "-----BEGIN PUBLIC KEY-----\n@@@invalid@@@\n-----END PUBLIC KEY-----\n";
            BSL_Buffer badPubBuf = {(uint8_t *)(uintptr_t)kBadPubKeyPem, (uint32_t)(sizeof(kBadPubKeyPem) - 1u)};
            CRYPT_EAL_PkeyCtx *badPubCtx = NULL;
#ifdef HITLS_BSL_ERR
            BSL_ERR_ClearError();
#endif
            int32_t badPubRet = CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_PEM, CRYPT_PUBKEY_SUBKEY, &badPubBuf,
                NULL, 0, &badPubCtx);
            ASSERT_NE(badPubRet, CRYPT_SUCCESS);
            ASSERT_TRUE(badPubCtx == NULL);
#ifdef HITLS_BSL_ERR
            ASSERT_EQ(BSL_ERR_GetLastError(), badPubRet);
            ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
        }

        /* Exact single-push DER regressions: second cert with invalid month 13 (0x0310000e),
         * second cert with invalid issuer string tag (HITLS_X509_ERR_PARSE_STR), duplicate AKID
         * extension (HITLS_X509_ERR_PARSE_EXT_REPEAT), and PUBLIC KEY PEM MAA= (0x03100007) */
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t badTimeRet = HITLS_X509_CertParseBundleFile(BSL_FORMAT_PEM, badTimeBundlePath, &bundleList);
        ASSERT_EQ(badTimeRet, BSL_ASN1_ERR_CHECK_TIME);
        ASSERT_TRUE(bundleList == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_ASN1_ERR_CHECK_TIME);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
        ASSERT_NE(ConfigureMtcClient(auxCfg, badTimeBundlePath, NULL, NULL, NULL, NULL), HITLS_APP_SUCCESS);

#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t badIssuerRet = HITLS_X509_CertParseBundleFile(BSL_FORMAT_PEM, badIssuerBundlePath, &bundleList);
        ASSERT_EQ(badIssuerRet, HITLS_X509_ERR_PARSE_STR);
        ASSERT_TRUE(bundleList == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_X509_ERR_PARSE_STR);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

        {
            HITLS_X509_Cert *dupExtCert = NULL;
#ifdef HITLS_BSL_ERR
            BSL_ERR_ClearError();
#endif
            int32_t dupExtRet = HITLS_X509_CertParseFile(BSL_FORMAT_ASN1,
                "../testdata/cert/asn1/extensions/cert_ext_akid_repeat.der", &dupExtCert);
            ASSERT_EQ(dupExtRet, HITLS_X509_ERR_PARSE_EXT_REPEAT);
            ASSERT_TRUE(dupExtCert == NULL);
#ifdef HITLS_BSL_ERR
            ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_X509_ERR_PARSE_EXT_REPEAT);
            ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
        }

        {
            static const char kBadDerPubKeyPem[] =
                "-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----\n";
            BSL_Buffer badDerPubBuf = {
                (uint8_t *)(uintptr_t)kBadDerPubKeyPem, (uint32_t)(sizeof(kBadDerPubKeyPem) - 1u)
            };
            CRYPT_EAL_PkeyCtx *badPubCtx = NULL;
#ifdef HITLS_BSL_ERR
            BSL_ERR_ClearError();
#endif
            int32_t badDerPubRet = CRYPT_EAL_DecodeBuffKey(BSL_FORMAT_PEM, CRYPT_PUBKEY_SUBKEY, &badDerPubBuf,
                NULL, 0, &badPubCtx);
            ASSERT_EQ(badDerPubRet, BSL_ASN1_ERR_DECODE_LEN);
            ASSERT_TRUE(badPubCtx == NULL);
#ifdef HITLS_BSL_ERR
            ASSERT_EQ(BSL_ERR_GetLastError(), BSL_ASN1_ERR_DECODE_LEN);
            ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
        }

        ASSERT_NE(ConfigureMtcClient(auxCfg, validHybridBundlePath, NULL, NULL, "82db4e030104", NULL),
            HITLS_APP_SUCCESS);
        ASSERT_EQ(ConfigureMtcClient(auxCfg, validHybridBundlePath, NULL, NULL, "82db4e030103", NULL),
            HITLS_APP_SUCCESS);

        /* 6e. Two-MTC-CA bundle + --mtc_ca_id selecting CA #2 + log_number-only JSON attaches subtree
         *     to the selected CA (and omits-ca_id without --mtc_ca_id reports CA-ID ambiguity cleanly) */
        static const uint8_t caId2[] = {0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x04u};
        ASSERT_TRUE(snprintf(validCa2Path, sizeof(validCa2Path), "%s/valid_ca2.pem", tmpDir) > 0);
        ASSERT_TRUE(snprintf(twoMtcCaBundlePath, sizeof(twoMtcCaBundlePath), "%s/two_mtc_ca_bundle.pem", tmpDir) > 0);
        ASSERT_TRUE(snprintf(logOnlyJsonPath, sizeof(logOnlyJsonPath), "%s/log_only_subtree.json", tmpDir) > 0);
        ASSERT_TRUE(snprintf(explicitCaAJsonPath, sizeof(explicitCaAJsonPath), "%s/explicit_ca_a.json", tmpDir) > 0);
        ASSERT_TRUE(snprintf(unknownCaIdJsonPath, sizeof(unknownCaIdJsonPath), "%s/unknown_ca_id.json", tmpDir) > 0);
        ASSERT_TRUE(snprintf(unknownLogIdJsonPath, sizeof(unknownLogIdJsonPath), "%s/unknown_log_id.json", tmpDir) > 0);
        ASSERT_TRUE(AppBuildTestMtcCaPem(validCa2Path, caId2, sizeof(caId2), spkiDer.data, spkiDer.dataLen,
            minSer, maxSer, true, true, true, true, true));
        ASSERT_EQ(BSL_SAL_ReadFile(validCa2Path, &tmpBufA, &lenA), BSL_SUCCESS);
        ASSERT_EQ(BSL_SAL_ReadFile(validCaPath, &tmpBufB, &lenB), BSL_SUCCESS);
        tmpCombined = (uint8_t *)BSL_SAL_Malloc(lenA + lenB + 1u);
        ASSERT_TRUE(tmpCombined != NULL);
        (void)memcpy(tmpCombined, tmpBufA, lenA);
        tmpCombined[lenA] = '\n';
        (void)memcpy(tmpCombined + lenA + 1u, tmpBufB, lenB);
        ASSERT_TRUE(AppWriteBytesToFile(twoMtcCaBundlePath, tmpCombined, lenA + lenB + 1u));
        BSL_SAL_FREE(tmpCombined);
        BSL_SAL_FREE(tmpBufB);
        BSL_SAL_FREE(tmpBufA);

        ASSERT_TRUE(snprintf(subtreeJsonBuf, sizeof(subtreeJsonBuf),
            "{\"log_number\":1,\"start\":0,\"end\":1,\"root_hash_hex\":\"%s\"}", leafRootHex) > 0);
        ASSERT_TRUE(AppWriteBytesToFile(logOnlyJsonPath, subtreeJsonBuf, strlen(subtreeJsonBuf)));
        ASSERT_TRUE(snprintf(subtreeJsonBuf, sizeof(subtreeJsonBuf),
            "{\"ca_id_hex\":\"82db4e030103\",\"log_number\":1,\"start\":0,\"end\":1,\"root_hash_hex\":\"%s\"}",
            leafRootHex) > 0);
        ASSERT_TRUE(AppWriteBytesToFile(explicitCaAJsonPath, subtreeJsonBuf, strlen(subtreeJsonBuf)));
        ASSERT_TRUE(snprintf(subtreeJsonBuf, sizeof(subtreeJsonBuf),
            "{\"ca_id_hex\":\"82db4e03017f\",\"log_number\":1,\"start\":0,\"end\":1,\"root_hash_hex\":\"%s\"}",
            leafRootHex) > 0);
        ASSERT_TRUE(AppWriteBytesToFile(unknownCaIdJsonPath, subtreeJsonBuf, strlen(subtreeJsonBuf)));
        ASSERT_TRUE(snprintf(subtreeJsonBuf, sizeof(subtreeJsonBuf),
            "{\"log_id_hex\":\"82db4e03017f0001\",\"start\":0,\"end\":1,\"root_hash_hex\":\"%s\"}",
            leafRootHex) > 0);
        ASSERT_TRUE(AppWriteBytesToFile(unknownLogIdJsonPath, subtreeJsonBuf, strlen(subtreeJsonBuf)));

        HITLS_CFG_FreeConfig(auxCfg);
        auxCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(auxCfg != NULL);
        ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(auxCfg, false), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(auxCfg, clientReqLm1, sizeof(clientReqLm1)), HITLS_SUCCESS);
        {
            char multiCaErr[512] = {0};
            AppStderrCapture cap = {0};
            ASSERT_TRUE(AppStderrCaptureBegin(&cap));
            int32_t ambigRet = ConfigureMtcClient(auxCfg, twoMtcCaBundlePath, NULL, NULL, NULL, logOnlyJsonPath);
            (void)AppStderrCaptureEnd(&cap, multiCaErr, sizeof(multiCaErr));
            ASSERT_EQ(ambigRet, HITLS_APP_INVALID_ARG);
            ASSERT_TRUE(strstr(multiCaErr, "--mtc_ca_id") != NULL);
            ASSERT_TRUE(strstr(multiCaErr, "\"ca_id_hex\"") != NULL);
            ASSERT_TRUE(strstr(multiCaErr, "\"log_id_hex\"") != NULL);
            ASSERT_TRUE(strstr(multiCaErr, "when multiple MTC CAs are loaded") != NULL);
            ASSERT_TRUE(strstr(multiCaErr, "root_hash_hex") == NULL);
        }
        {
            char unkCaErr[512] = {0};
            AppStderrCapture cap = {0};
            ASSERT_TRUE(AppStderrCaptureBegin(&cap));
            int32_t unkCaRet = ConfigureMtcClient(auxCfg, twoMtcCaBundlePath, NULL, NULL, NULL, unknownCaIdJsonPath);
            (void)AppStderrCaptureEnd(&cap, unkCaErr, sizeof(unkCaErr));
            ASSERT_EQ(unkCaRet, HITLS_APP_INVALID_ARG);
            ASSERT_TRUE(strstr(unkCaErr, "\"ca_id_hex\"") != NULL);
            ASSERT_TRUE(strstr(unkCaErr, "does not match any registered MTC CA") != NULL);
            ASSERT_TRUE(strstr(unkCaErr, "root_hash_hex") == NULL);
        }
        {
            char unkLogErr[512] = {0};
            AppStderrCapture cap = {0};
            ASSERT_TRUE(AppStderrCaptureBegin(&cap));
            int32_t unkLogRet = ConfigureMtcClient(auxCfg, twoMtcCaBundlePath, NULL, NULL, NULL, unknownLogIdJsonPath);
            (void)AppStderrCaptureEnd(&cap, unkLogErr, sizeof(unkLogErr));
            ASSERT_EQ(unkLogRet, HITLS_APP_INVALID_ARG);
            ASSERT_TRUE(strstr(unkLogErr, "\"log_id_hex\"") != NULL);
            ASSERT_TRUE(strstr(unkLogErr, "does not match any registered MTC CA") != NULL);
            ASSERT_TRUE(strstr(unkLogErr, "root_hash_hex") == NULL);
        }
        /* Known explicit ca_id_hex in multi-CA bundle without --mtc_ca_id attaches subtree to CA A */
        ASSERT_EQ(ConfigureMtcClient(auxCfg, twoMtcCaBundlePath, NULL, NULL, NULL, explicitCaAJsonPath),
            HITLS_APP_SUCCESS);
        ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);
        /* --mtc_ca_id selecting CA A + log_number-only JSON attaches subtree to CA A */
        ASSERT_EQ(ConfigureMtcClient(auxCfg, twoMtcCaBundlePath, NULL, NULL, "82db4e030103", logOnlyJsonPath),
            HITLS_APP_SUCCESS);
        ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);

        /* Duplicate identical MTC CA certs [CA A, CA A] count as one distinct CA -> log_number-only JSON succeeds */
        ASSERT_TRUE(snprintf(dupSameMtcCaBundlePath, sizeof(dupSameMtcCaBundlePath),
            "%s/dup_same_mtc_ca_bundle.pem", tmpDir) > 0);
        ASSERT_EQ(BSL_SAL_ReadFile(validCaPath, &tmpBufA, &lenA), BSL_SUCCESS);
        tmpCombined = (uint8_t *)BSL_SAL_Malloc(lenA * 2u + 1u);
        ASSERT_TRUE(tmpCombined != NULL);
        (void)memcpy(tmpCombined, tmpBufA, lenA);
        tmpCombined[lenA] = '\n';
        (void)memcpy(tmpCombined + lenA + 1u, tmpBufA, lenA);
        ASSERT_TRUE(AppWriteBytesToFile(dupSameMtcCaBundlePath, tmpCombined, lenA * 2u + 1u));
        BSL_SAL_FREE(tmpCombined);
        BSL_SAL_FREE(tmpBufA);
        HITLS_CFG_FreeConfig(auxCfg);
        auxCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(auxCfg != NULL);
        ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(auxCfg, false), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(auxCfg, clientReqLm1, sizeof(clientReqLm1)), HITLS_SUCCESS);
        ASSERT_EQ(ConfigureMtcClient(auxCfg, dupSameMtcCaBundlePath, NULL, NULL, NULL, logOnlyJsonPath),
            HITLS_APP_SUCCESS);
        ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, auxCfg, NULL, NULL, NULL, 0, NULL), 0);
        HITLS_CFG_FreeConfig(auxCfg);
        auxCfg = NULL;
    }

    /* Direct API ownership: caller frees storeA immediately -> snapshot still verifies */
    storeA = HITLS_MTC_TrustStoreNew();
    storeB = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(storeA != NULL && storeB != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(storeA, caId, sizeof(caId), CRYPT_MD_SHA256, NULL, 0, 0),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(storeA, caId, sizeof(caId), 1u, 0, 1,
        leafRootHash, leafRootHashLen), HITLS_PKI_SUCCESS);
    static const uint8_t caIdB[] = {0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x04u};
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(storeB, caIdB, sizeof(caIdB), CRYPT_MD_SHA256, NULL, 0, 0),
        HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(storeB, caIdB, sizeof(caIdB), 1u, 0, 1,
        leafRootHash, leafRootHashLen), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cfg, storeA), HITLS_SUCCESS);
    HITLS_MTC_TrustStoreFree(storeA);
    storeA = NULL;
    ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, cfg, NULL, NULL, NULL, 0, NULL), 0);

    /* Replacing snapshot with storeB (different CA) replaces trust -> CA A cert now FAILS verification */
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cfg, storeB), HITLS_SUCCESS);
    HITLS_MTC_TrustStoreFree(storeB);
    storeB = NULL;
    ASSERT_NE(RunSingleMtcHandshake(srvVerifyCfg, cfg, NULL, NULL, NULL, 0, NULL), 0);

    /* Re-attach CA A snapshot, confirm PASS, then clear via NULL and confirm FAIL */
    ASSERT_EQ(ConfigureMtcClient(cfg, NULL, NULL, NULL, "82db4e030103", certASubtreeJsonPath), HITLS_APP_SUCCESS);
    ASSERT_EQ(RunSingleMtcHandshake(srvVerifyCfg, cfg, NULL, NULL, NULL, 0, NULL), 0);
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cfg, NULL), HITLS_SUCCESS);
    ASSERT_NE(RunSingleMtcHandshake(srvVerifyCfg, cfg, NULL, NULL, NULL, 0, NULL), 0);

EXIT:
    BSL_SAL_FREE(tmpCombined);
    BSL_SAL_FREE(tmpBufB);
    BSL_SAL_FREE(tmpBufA);
    BSL_LIST_FREE(bundleList, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_CFG_FreeConfig(auxCfg);
    HITLS_CFG_FreeConfig(x509SrvCfg);
#ifdef UT_APP_MTC_ENC_KEY_DEPS
    HITLS_CFG_FreeConfig(pwdCfg);
    CRYPT_EAL_LibCtxFree(pwdLibCtx);
#endif
    HITLS_X509_CertFree(leafMtcCert);
    CRYPT_EAL_PkeyFreeCtx(leafMtcKey);
    HITLS_CFG_FreeConfig(srvVerifyCfg);
    HITLS_MTC_TrustStoreFree(storeB);
    HITLS_MTC_TrustStoreFree(storeA);
    HITLS_CFG_FreeConfig(cfg);
    BSL_SAL_FREE(spkiDer.data);
    CRYPT_EAL_PkeyFreeCtx(caKey);
    if (tmpDir != NULL) {
        if (badMtcBundlePath[0] != '\0') {
            (void)unlink(badMtcBundlePath);
        }
        if (badPemBundlePath[0] != '\0') {
            (void)unlink(badPemBundlePath);
        }
        if (truncPemBundlePath[0] != '\0') {
            (void)unlink(truncPemBundlePath);
        }
        if (badDerBundlePath[0] != '\0') {
            (void)unlink(badDerBundlePath);
        }
        if (badTimeCertPath[0] != '\0') {
            (void)unlink(badTimeCertPath);
        }
        if (badTimeBundlePath[0] != '\0') {
            (void)unlink(badTimeBundlePath);
        }
        if (badIssuerCertPath[0] != '\0') {
            (void)unlink(badIssuerCertPath);
        }
        if (badIssuerBundlePath[0] != '\0') {
            (void)unlink(badIssuerBundlePath);
        }
        if (caThenNonCaBundlePath[0] != '\0') {
            (void)unlink(caThenNonCaBundlePath);
        }
        if (twoX509CaBundlePath[0] != '\0') {
            (void)unlink(twoX509CaBundlePath);
        }
        if (dupSameMtcCaBundlePath[0] != '\0') {
            (void)unlink(dupSameMtcCaBundlePath);
        }
        if (validHybridBundlePath[0] != '\0') {
            (void)unlink(validHybridBundlePath);
        }
        if (validCa2Path[0] != '\0') {
            (void)unlink(validCa2Path);
        }
        if (twoMtcCaBundlePath[0] != '\0') {
            (void)unlink(twoMtcCaBundlePath);
        }
        if (logOnlyJsonPath[0] != '\0') {
            (void)unlink(logOnlyJsonPath);
        }
        if (explicitCaAJsonPath[0] != '\0') {
            (void)unlink(explicitCaAJsonPath);
        }
        if (unknownCaIdJsonPath[0] != '\0') {
            (void)unlink(unknownCaIdJsonPath);
        }
        if (unknownLogIdJsonPath[0] != '\0') {
            (void)unlink(unknownLogIdJsonPath);
        }
        if (certASubtreeJsonPath[0] != '\0') {
            (void)unlink(certASubtreeJsonPath);
        }
        if (certBSubtreeJsonPath[0] != '\0') {
            (void)unlink(certBSubtreeJsonPath);
        }
        (void)unlink(validCaPath);
        (void)unlink(nonCritCaPath);
        (void)unlink(badSerialCaPath);
        (void)unlink(noKcsCaPath);
        (void)unlink(unsignedNoExtPath);
        (void)unlink(rdnaNoExtPath);
        (void)unlink(rawPubPath);
        (void)unlink(validJsonPath);
        (void)unlink(badJsonPath);
        (void)rmdir(tmpDir);
    }
    if (appCtxCreated) {
        AppPrintErrorUioUnInit();
        HITLS_APP_FreeLibCtx();
    }
#endif
}
/* END_CASE */

/**
 * @test   UT_HITLS_APP_MtcServerAndAnchorOpt_TC001
 * @spec   PR 1994 C10 / C16 / C23 / T4.1
 * @title  Verify s_client --mtc_anchor_id validation and ConfigureMtcServer conflict/ambiguity/advertising rules.
 * @precon HITLS_TLS_MTC enabled.
 * @brief  1. Test s_client --mtc_anchor_id with empty, odd, non-hex, 33-byte, and non-canonical values.
 *         2. Test ConfigureMtcServer single-slot, three-way coexistence, mismatched X.509 key, landmark_pattern
 *            without landmark target, ambiguous anchor_id, conflicting explicit anchor_id vs embedded properties,
 *            matching anchor_id preserving embedded trust_anchor_groups, and advertised anchors on handshake.
 * @expect Invalid options fail with accurate option names; valid configs negotiate expected mode and anchor list.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_MtcServerAndAnchorOpt_TC001(void)
{
#ifndef UT_APP_MTC_P256_PEM_DEPS
    SKIP_TEST();
#else
    static const char kSaCert[] = "../testdata/cert/mtc/standalone_mtc.pem";
    static const char kLmCert[] = "../testdata/cert/mtc/landmark_mtc.pem";
    static const char kMtcKey[] = "../testdata/cert/mtc/mtc_server.key";
    static const char kX509Cert[] = "../testdata/cert/mtc/x509.crt";
    static const char kX509Key[] = "../testdata/cert/mtc/x509.key";

    HITLS_Config *sCfg = NULL;
    HITLS_Config *cCfg = NULL;
    char errBuf[2048] = {0};
    bool appCtxCreated = false;

    /* Part A: s_client --mtc_anchor_id negative cases must fail and cite --mtc_anchor_id */
    char hex33[67];
    for (uint32_t i = 0; i < 33u; i++) {
        hex33[i * 2u] = '0';
        hex33[i * 2u + 1u] = '1';
    }
    hex33[66] = '\0';
    const char *badAnchors[] = {"", "abc", "zzzz", hex33, "8001"};
    for (uint32_t i = 0; i < sizeof(badAnchors) / sizeof(badAnchors[0]); i++) {
        char *argv[] = {
            "s_client", "-host", "127.0.0.1", "-port", "4433",
            "--mtc", "--mtc_anchor_id", (char *)badAnchors[i], "-noverify", "-prexit", "-quiet"
        };
        AppStderrCapture cap = {0};
        ASSERT_TRUE(AppStderrCaptureBegin(&cap));
        int ret = RunClient((int)(sizeof(argv) / sizeof(argv[0])), argv);
        (void)AppStderrCaptureEnd(&cap, errBuf, sizeof(errBuf));
        ASSERT_NE(ret, HITLS_APP_SUCCESS);
        ASSERT_TRUE(strstr(errBuf, "--mtc_anchor_id") != NULL);
    }

    /* Valid exact 32-byte canonical anchor ID accepted by s_client in an actual handshake */
    char hex32[65];
    for (uint32_t i = 0; i < 32u; i++) {
        hex32[i * 2u] = '0';
        hex32[i * 2u + 1u] = '1';
    }
    hex32[64] = '\0';
    {
        char portString[8] = {0};
        char *serverArgv[] = {
            "s_server", "-accept", TLS_AUTH_BIND_PLACEHOLDER, "-tls1_3",
            "--mtc", "--mtc_cert", (char *)kSaCert, "--mtc_key", (char *)kMtcKey,
            "--mtc_x509_cert", (char *)kX509Cert, "--mtc_x509_key", (char *)kX509Key,
            "-noverify", "-accept_once", "-quiet"
        };
        char *clientArgv[] = {
            "s_client", "-host", TLS_AUTH_SERVER_NAME, "-port", portString, "-tls1_3",
            "--mtc", "--mtc_anchor_id", hex32, "-noverify", "-prexit", "-quiet"
        };
        ASSERT_TRUE(RunHandshakeProcesses(serverArgv, sizeof(serverArgv) / sizeof(serverArgv[0]),
            clientArgv, (int)(sizeof(clientArgv) / sizeof(clientArgv[0])),
            portString, sizeof(portString), HITLS_APP_SUCCESS, true));
    }

    /* Part B: ConfigureMtcServer rules */
    ASSERT_TRUE(APP_Create_LibCtx() != NULL);
    appCtxCreated = true;
    ASSERT_EQ(AppPrintErrorUioInit(stderr), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_CertMethodInit(), HITLS_SUCCESS);
    HITLS_CryptMethodInit();
    AppInitTestRand();

    /* 1. --mtc_landmark_pattern without landmark target must fail */
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    HITLS_MtcServerCfg patNoLm = {
        .standaloneCert = kSaCert,
        .mtcKey = kMtcKey,
        .landmarkPattern = "82db4e82db4e030301010303020201012a80",
        .forceLandmark = false,
    };
    ASSERT_NE(ConfigureMtcServer(sCfg, &patNoLm), HITLS_APP_SUCCESS);

    /* 2. Ambiguous --mtc_anchor_id when both standaloneCert and landmarkCert are set without pattern */
    HITLS_CFG_FreeConfig(sCfg);
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    HITLS_MtcServerCfg ambigCfg = {
        .standaloneCert = kSaCert,
        .landmarkCert = kLmCert,
        .mtcKey = kMtcKey,
        .anchorId = "82db4e030103",
    };
    ASSERT_NE(ConfigureMtcServer(sCfg, &ambigCfg), HITLS_APP_SUCCESS);

    /* 3. Explicit canonical --mtc_anchor_id conflicting with embedded CERTIFICATE PROPERTIES */
    HITLS_CFG_FreeConfig(sCfg);
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    HITLS_MtcServerCfg conflictSa = {
        .standaloneCert = kSaCert,
        .mtcKey = kMtcKey,
        .anchorId = "82db4e030104",
    };
    ASSERT_EQ(ConfigureMtcServer(sCfg, &conflictSa), HITLS_MTC_ERR_PROPS_ID_MISMATCH);

    HITLS_CFG_FreeConfig(sCfg);
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    HITLS_MtcServerCfg conflictLm = {
        .standaloneCert = kLmCert,
        .mtcKey = kMtcKey,
        .anchorId = "82db4e030103010163", /* landmark 99 != embedded 42 */
        .forceLandmark = true,
    };
    ASSERT_EQ(ConfigureMtcServer(sCfg, &conflictLm), HITLS_MTC_ERR_PROPS_ID_MISMATCH);

    /* 3b. Embedded zero-length trust_anchor_groups (propType=1, propLen=0) MUST be rejected even with --mtc_anchor_id */
    {
        char badPropsDirTmpl[] = "/tmp/hitls_mtc_props_XXXXXX";
        char *badPropsDir = mkdtemp(badPropsDirTmpl);
        ASSERT_TRUE(badPropsDir != NULL);
        char badPropsPemPath[256] = {0};
        ASSERT_TRUE(snprintf(badPropsPemPath, sizeof(badPropsPemPath), "%s/empty_groups.pem", badPropsDir) > 0);
        uint8_t *saPemData = NULL;
        uint32_t saPemLen = 0;
        ASSERT_TRUE(AppExtractCertOnlyPem(kSaCert, &saPemData, &saPemLen));
        /* Blob: totalLen=14, propType=0 len=6 (82db4e030103), propType=1 len=0 */
        static const uint8_t badPropsBlob[] = {
            0x00u, 0x0eu,
            0x00u, 0x00u, 0x00u, 0x06u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u,
            0x00u, 0x01u, 0x00u, 0x00u
        };
        char propsOnlyPath[256] = {0};
        ASSERT_TRUE(snprintf(propsOnlyPath, sizeof(propsOnlyPath), "%s/props.pem", badPropsDir) > 0);
        ASSERT_TRUE(AppWritePemFile(propsOnlyPath, "CERTIFICATE PROPERTIES", badPropsBlob, sizeof(badPropsBlob)));
        FILE *fpOut = fopen(badPropsPemPath, "wb");
        FILE *fpProps = fopen(propsOnlyPath, "rb");
        ASSERT_TRUE(fpOut != NULL && fpProps != NULL);
        uint8_t copyBuf[512];
        size_t rn = fread(copyBuf, 1u, sizeof(copyBuf), fpProps);
        ASSERT_TRUE(rn > 0);
        ASSERT_EQ(fwrite(copyBuf, 1u, rn, fpOut), rn);
        ASSERT_EQ(fwrite(saPemData, 1u, saPemLen, fpOut), (size_t)saPemLen);
        (void)fclose(fpProps);
        (void)fclose(fpOut);
        BSL_SAL_FREE(saPemData);

        HITLS_CFG_FreeConfig(sCfg);
        sCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(sCfg != NULL);
        HITLS_MtcServerCfg emptyGroupsCfg = {
            .standaloneCert = badPropsPemPath,
            .mtcKey = kMtcKey,
            .anchorId = "82db4e030103",
        };
        ASSERT_EQ(ConfigureMtcServer(sCfg, &emptyGroupsCfg), HITLS_MTC_ERR_PROPS_LEN);

        /* 3c. Malformed nonempty embedded trust_anchor_groups MUST fail even when overridden by a valid pattern */
        char malformedGroupsPemPath[256] = {0};
        ASSERT_TRUE(snprintf(malformedGroupsPemPath, sizeof(malformedGroupsPemPath),
            "%s/malformed_groups.pem", badPropsDir) > 0);
        uint8_t *lmPemData = NULL;
        uint32_t lmPemLen = 0;
        ASSERT_TRUE(AppExtractCertOnlyPem(kLmCert, &lmPemData, &lmPemLen));
        /* Blob: totalLen=19, propType=0 len=9 (82db4e03010301012a), propType=1 len=2 (listLen=5 truncated) */
        static const uint8_t malformedGroupsBlob[] = {
            0x00u, 0x13u,
            0x00u, 0x00u, 0x00u, 0x09u,
            0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x01u, 0x01u, 0x2au,
            0x00u, 0x01u, 0x00u, 0x02u, 0x00u, 0x05u
        };
        ASSERT_TRUE(AppWritePemFile(propsOnlyPath, "CERTIFICATE PROPERTIES",
            malformedGroupsBlob, sizeof(malformedGroupsBlob)));
        fpOut = fopen(malformedGroupsPemPath, "wb");
        fpProps = fopen(propsOnlyPath, "rb");
        ASSERT_TRUE(fpOut != NULL && fpProps != NULL);
        rn = fread(copyBuf, 1u, sizeof(copyBuf), fpProps);
        ASSERT_TRUE(rn > 0);
        ASSERT_EQ(fwrite(copyBuf, 1u, rn, fpOut), rn);
        ASSERT_EQ(fwrite(lmPemData, 1u, lmPemLen, fpOut), (size_t)lmPemLen);
        (void)fclose(fpProps);
        (void)fclose(fpOut);
        BSL_SAL_FREE(lmPemData);

        HITLS_CFG_FreeConfig(sCfg);
        sCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(sCfg != NULL);
        HITLS_MtcServerCfg overrideMalformedCfg = {
            .standaloneCert = malformedGroupsPemPath,
            .mtcKey = kMtcKey,
            .anchorId = "82db4e03010301012a",
            .landmarkPattern = "82db4e82db4e030301010303020201010180",
            .forceLandmark = true,
        };
        ASSERT_EQ(ConfigureMtcServer(sCfg, &overrideMalformedCfg), HITLS_MTC_ERR_PROPS_LEN);

        (void)unlink(malformedGroupsPemPath);
        (void)unlink(propsOnlyPath);
        (void)unlink(badPropsPemPath);
        (void)rmdir(badPropsDir);
    }

    /* 4. Three-way coexistence with mismatched X.509 key must fail */
    HITLS_CFG_FreeConfig(sCfg);
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    HITLS_MtcServerCfg badX509Key = {
        .standaloneCert = kSaCert,
        .landmarkCert = kLmCert,
        .mtcKey = kMtcKey,
        .x509Cert = kX509Cert,
        .x509Key = kMtcKey,
    };
    ASSERT_NE(ConfigureMtcServer(sCfg, &badX509Key), HITLS_APP_SUCCESS);

    /* 5. Matching --mtc_anchor_id on landmark cert without pattern preserves embedded trust_anchor_groups */
    HITLS_CFG_FreeConfig(sCfg);
    sCfg = HITLS_CFG_NewTLS13Config();
    cCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL && cCfg != NULL);
    HITLS_MtcServerCfg matchLm = {
        .standaloneCert = kLmCert,
        .mtcKey = kMtcKey,
        .anchorId = "82db4e03010301012a",
        .forceLandmark = true,
    };
    ASSERT_EQ(ConfigureMtcServer(sCfg, &matchLm), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, true), HITLS_SUCCESS);
    static const uint8_t lmGroupAnchor[] = {0x09u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x02u, 0x01u, 0x2au};
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, lmGroupAnchor, sizeof(lmGroupAnchor)), HITLS_SUCCESS);
    bool useMtc = false, useLm = false;
    uint8_t peerAnchors[128] = {0};
    uint32_t peerAnchorsLen = 0;
    ASSERT_EQ(RunSingleMtcHandshake(sCfg, cCfg, &useMtc, &useLm, peerAnchors, sizeof(peerAnchors), &peerAnchorsLen),
        0);
    ASSERT_TRUE(useMtc && useLm);
    /* Server advertised only the landmark slot's anchor (not standalone CA anchor) */
    static const uint8_t expectLmId[] = {0x09u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x01u, 0x01u, 0x2au};
    ASSERT_EQ(peerAnchorsLen, (uint32_t)sizeof(expectLmId));
    ASSERT_TRUE(memcmp(peerAnchors, expectLmId, sizeof(expectLmId)) == 0);

    /* 6. Three-way coexistence succeeds and advertises both landmark & standalone usable anchors */
    HITLS_CFG_FreeConfig(sCfg);
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    HITLS_MtcServerCfg threeWay = {
        .standaloneCert = kSaCert,
        .landmarkCert = kLmCert,
        .mtcKey = kMtcKey,
        .x509Cert = kX509Cert,
        .x509Key = kX509Key,
    };
    ASSERT_EQ(ConfigureMtcServer(sCfg, &threeWay), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    peerAnchorsLen = 0;
    ASSERT_EQ(RunSingleMtcHandshake(sCfg, cCfg, &useMtc, &useLm, peerAnchors, sizeof(peerAnchors), &peerAnchorsLen),
        0);
    ASSERT_TRUE(useMtc && useLm);
    static const uint8_t expectBothIds[] = {
        0x09u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u, 0x01u, 0x01u, 0x2au,
        0x06u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u
    };
    ASSERT_EQ(peerAnchorsLen, (uint32_t)sizeof(expectBothIds));
    ASSERT_TRUE(memcmp(peerAnchors, expectBothIds, sizeof(expectBothIds)) == 0);

    /* 7. C14: --mtc_landmark + --mtc_x509_cert honors forceLandmark (landmark slot + X.509 fallback) */
    HITLS_CFG_FreeConfig(sCfg);
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    HITLS_MtcServerCfg lmPlusX509 = {
        .standaloneCert = kLmCert,
        .mtcKey = kMtcKey,
        .x509Cert = kX509Cert,
        .x509Key = kX509Key,
        .landmarkPattern = "82db4e82db4e030301010303020201012a2a",
        .forceLandmark = true,
    };
    ASSERT_EQ(ConfigureMtcServer(sCfg, &lmPlusX509), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    peerAnchorsLen = 0;
    ASSERT_EQ(RunSingleMtcHandshake(sCfg, cCfg, &useMtc, &useLm, peerAnchors, sizeof(peerAnchors), &peerAnchorsLen),
        0);
    ASSERT_TRUE(useMtc && useLm);
    ASSERT_EQ(peerAnchorsLen, (uint32_t)sizeof(expectLmId));
    ASSERT_TRUE(memcmp(peerAnchors, expectLmId, sizeof(expectLmId)) == 0);
    /* Plain client without trust_anchors falls back to X.509 on the same --mtc_landmark + --mtc_x509_cert server */
    HITLS_CFG_FreeConfig(cCfg);
    cCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(cCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(RunSingleMtcHandshake(sCfg, cCfg, &useMtc, &useLm, peerAnchors, sizeof(peerAnchors), &peerAnchorsLen),
        0);
    ASSERT_TRUE(!useMtc && !useLm);

    /* 8. C14: Conflicting --mtc_landmark + --mtc_landmark_cert fails explicitly */
    HITLS_CFG_FreeConfig(sCfg);
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    HITLS_MtcServerCfg conflictForceLm = {
        .standaloneCert = kSaCert,
        .landmarkCert = kLmCert,
        .mtcKey = kMtcKey,
        .forceLandmark = true,
    };
    ASSERT_EQ(ConfigureMtcServer(sCfg, &conflictForceLm), HITLS_APP_INVALID_ARG);

EXIT:
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(sCfg);
    if (appCtxCreated) {
        AppPrintErrorUioUnInit();
        HITLS_APP_FreeLibCtx();
    }
#endif
}
/* END_CASE */

/**
 * @test   UT_HITLS_APP_MtcTrustedSubtreeJson_TC001
 * @spec   PR 1994 C17 / C29 / T4.2
 * @title  Verify strict RFC 8259 JSON parsing and identity/hex/range validation for MTC trusted subtree files.
 * @precon HITLS_TLS_MTC enabled.
 * @brief  1. Test valid trusted subtree JSON variants (ca_id_hex + log_number, log_id_hex cross-check, escapes).
 *         2. Test malformed JSON syntax (empty, NUL, non-object, duplicate/unknown keys, wrong types, escapes,
 *            surrogates, trailing comma/garbage), bad integers (negative, +1, leading zero, float, exponent,
 *            overflow, log_number 0/65536, bad start/end/alignment), bad hex (31/33/65B, odd, non-hex), and
 *            identity mismatches (ca_id_hex vs log_id_hex vs --mtc_ca_id, log_number vs log_id_hex).
 * @expect Valid JSONs succeed; every invalid JSON fails with an error message containing field name or offset.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_MtcTrustedSubtreeJson_TC001(void)
{
#ifndef UT_APP_MTC_SUBTREE_JSON_DEPS
    SKIP_TEST();
#else
    char dirTmpl[] = "/tmp/hitls_mtc_t42_XXXXXX";
    char *tmpDir = NULL;
    char jsonPath[256] = {0};
    char errBuf[2048] = {0};
    bool appCtxCreated = false;

    ASSERT_TRUE(APP_Create_LibCtx() != NULL);
    appCtxCreated = true;
    ASSERT_EQ(AppPrintErrorUioInit(stderr), HITLS_APP_SUCCESS);
    ASSERT_EQ(HITLS_CertMethodInit(), HITLS_SUCCESS);
    HITLS_CryptMethodInit();
    AppInitTestRand();

    tmpDir = mkdtemp(dirTmpl);
    ASSERT_TRUE(tmpDir != NULL);
    ASSERT_TRUE(snprintf(jsonPath, sizeof(jsonPath), "%s/subtree.json", tmpDir) > 0);

    static const char kHash32[] = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /* 1. Valid JSON cases */
    const struct {
        const char *caIdCli;
        const char *json;
    } validCases[] = {
        {
            NULL,
            "{\n  \"ca_id_hex\": \"82DB4E030103\",\n  \"log_number\": 1,\n"
            "  \"start\": 0,\n  \"end\": 4,\n"
            "  \"root_hash_hex\": \"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"\n}\n"
        },
        {
            "82db4e030103",
            "{\"ca_id_hex\":\"82db4e030103\",\"log_id_hex\":\"82db4e0301030001\","
            "\"log_number\":1,\"start\":0,\"end\":8,"
            "\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}"
        },
        {
            NULL,
            "{\"log_id_hex\":\"82db4e0301030001\",\"start\":4,\"end\":8,"
            "\"root_hash_hex\":\"\\u00300112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}"
        },
    };
    for (uint32_t i = 0; i < sizeof(validCases) / sizeof(validCases[0]); i++) {
        ASSERT_TRUE(AppWriteBytesToFile(jsonPath, validCases[i].json, strlen(validCases[i].json)));
        HITLS_Config *cfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(cfg != NULL);
        int32_t ret = ConfigureMtcClient(cfg, NULL, NULL, NULL, validCases[i].caIdCli, jsonPath);
        HITLS_CFG_FreeConfig(cfg);
        ASSERT_EQ(ret, HITLS_APP_SUCCESS);
    }

    /* 2. Embedded NUL byte in JSON file */
    {
        static const uint8_t nulJson[] = {'{', '"', 's', 't', 'a', 'r', 't', '"', ':', '0', '\0', '}'};
        ASSERT_TRUE(AppWriteBytesToFile(jsonPath, nulJson, sizeof(nulJson)));
        HITLS_Config *cfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(cfg != NULL);
        AppStderrCapture cap = {0};
        ASSERT_TRUE(AppStderrCaptureBegin(&cap));
        int32_t ret = ConfigureMtcClient(cfg, NULL, NULL, NULL, "82db4e030103", jsonPath);
        (void)AppStderrCaptureEnd(&cap, errBuf, sizeof(errBuf));
        HITLS_CFG_FreeConfig(cfg);
        ASSERT_NE(ret, HITLS_APP_SUCCESS);
        ASSERT_TRUE(strstr(errBuf, "offset") != NULL);
    }

    /* 3. Unescaped control byte 0x01 inside string */
    {
        char ctrlJson[256];
        int n = snprintf(ctrlJson, sizeof(ctrlJson),
            "{\"ca_id_hex\":\"82db\x01" "03\",\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"%s\"}",
            kHash32);
        ASSERT_TRUE(n > 0);
        ASSERT_TRUE(AppWriteBytesToFile(jsonPath, ctrlJson, (size_t)n));
        HITLS_Config *cfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(cfg != NULL);
        AppStderrCapture cap = {0};
        ASSERT_TRUE(AppStderrCaptureBegin(&cap));
        int32_t ret = ConfigureMtcClient(cfg, NULL, NULL, NULL, NULL, jsonPath);
        (void)AppStderrCaptureEnd(&cap, errBuf, sizeof(errBuf));
        HITLS_CFG_FreeConfig(cfg);
        ASSERT_NE(ret, HITLS_APP_SUCCESS);
        ASSERT_TRUE(strstr(errBuf, "offset") != NULL);
    }

    /* 4. Exhaustive malformed syntax, integer, hex, and cross-check negative cases */
    const struct {
        const char *caIdCli;
        const char *json;
        const char *expectDiag;
    } badCases[] = {
        /* Syntax */
        {"82db4e030103", "", "empty"},
        {"82db4e030103", "   \n\t ", "offset"},
        {"82db4e030103", "[]", "offset"},
        {"82db4e030103", "\"abc\"", "offset"},
        {"82db4e030103", "123", "offset"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "start"},
        {"82db4e030103", "{\"extra\":1,\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "extra"},
        {"82db4e030103", "{\"log_number\":1,\"start\":\"0\",\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "start"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":123}", "root_hash_hex"},
        {"82db4e030103", "{\"log_number\":true,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "log_number"},
        {"82db4e030103", "{\"root_hash_hex\":\"abcd", "offset"},
        {"82db4e030103", "{\"root_hash_hex\":\"\\x00\"}", "offset"},
        {"82db4e030103", "{\"root_hash_hex\":\"\\uD800\"}", "offset"},
        {"82db4e030103", "{\"root_hash_hex\":\"\\uDC00\"}", "offset"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\",}", "offset"},
        {"82db4e030103", "{\"log_number\":1 \"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "offset"},
        {"82db4e030103", "{\"log_number\" 1,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "offset"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"} trailing", "offset"},
        /* Integers */
        {"82db4e030103", "{\"log_number\":1,\"start\":-1,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "start"},
        {"82db4e030103", "{\"log_number\":1,\"start\":+1,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "start"},
        {"82db4e030103", "{\"log_number\":01,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "log_number"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":4.0,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "end"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":1e2,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "end"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":18446744073709551616,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "end"},
        {"82db4e030103", "{\"log_number\":0,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "log_number"},
        {"82db4e030103", "{\"log_number\":65536,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "log_number"},
        {"82db4e030103", "{\"log_number\":1,\"start\":4,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "start"},
        {"82db4e030103", "{\"log_number\":1,\"start\":8,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "start"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":281474976710656,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "end"},
        {"82db4e030103", "{\"log_number\":1,\"start\":1,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "start"},
        /* Hex & length (no truncation!) */
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"\"}", "root_hash_hex"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddee\"}", "root_hash_hex"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeef\"}", "root_hash_hex"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeffaa\"}", "root_hash_hex"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"zz112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "root_hash_hex"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeffaa\"}", "root_hash_hex"},
        /* Missing required fields & multi-identity cross-checks */
        {"82db4e030103", "{\"log_number\":1,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "start"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "end"},
        {"82db4e030103", "{\"log_number\":1,\"start\":0,\"end\":4}", "root_hash_hex"},
        {"82db4e030103", "{\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "log_number"},
        {"82db4e030103", "{\"ca_id_hex\":\"82db4e030104\",\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "ca_id_hex"},
        {NULL, "{\"ca_id_hex\":\"82db4e030104\",\"log_id_hex\":\"82db4e0301030001\",\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "ca_id_hex"},
        {"82db4e030104", "{\"log_id_hex\":\"82db4e0301030001\",\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "log_id_hex"},
        {NULL, "{\"log_id_hex\":\"82db4e0301030001\",\"log_number\":2,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "log_number"},
        {NULL, "{\"ca_id_hex\":\"8001\",\"log_number\":1,\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "ca_id_hex"},
        {NULL, "{\"log_id_hex\":\"82db4e0301030101\",\"start\":0,\"end\":4,\"root_hash_hex\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}", "log_id_hex"},
    };
    for (uint32_t i = 0; i < sizeof(badCases) / sizeof(badCases[0]); i++) {
        ASSERT_TRUE(AppWriteBytesToFile(jsonPath, badCases[i].json, strlen(badCases[i].json)));
        HITLS_Config *cfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(cfg != NULL);
        AppStderrCapture cap = {0};
        ASSERT_TRUE(AppStderrCaptureBegin(&cap));
        int32_t ret = ConfigureMtcClient(cfg, NULL, NULL, NULL, badCases[i].caIdCli, jsonPath);
        (void)AppStderrCaptureEnd(&cap, errBuf, sizeof(errBuf));
        HITLS_CFG_FreeConfig(cfg);
        ASSERT_NE(ret, HITLS_APP_SUCCESS);
        ASSERT_TRUE(strstr(errBuf, badCases[i].expectDiag) != NULL);
    }

EXIT:
    if (tmpDir != NULL) {
        (void)unlink(jsonPath);
        (void)rmdir(tmpDir);
    }
    AppPrintErrorUioUnInit();
    if (appCtxCreated) {
        HITLS_APP_FreeLibCtx();
    }
#endif
}
/* END_CASE */

#ifdef UT_APP_SERVER_MSG_CB_DEPS
static bool AppTestMonotonicMs(int64_t *msOut)
{
    struct timespec ts;
    if (msOut == NULL || clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return false;
    }
    *msOut = (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
    return true;
}

static bool RunServerHttpProbeEx(char **serverArgv, size_t serverArgc, bool expectMsgCb,
    bool sendMtcAnchor, uint32_t delayBeforeSendMs, bool idleClient,
    char *respOut, size_t respCap, char *serverLogOut, size_t serverLogCap, int64_t *elapsedMsOut)
{
    int readyPipe[2] = {-1, -1};
    int logFd = -1;
    char logTmpl[] = "/tmp/hitls_srv_log_XXXXXX";
    if (respOut != NULL && respCap > 0) {
        respOut[0] = '\0';
    }
    if (serverLogOut != NULL && serverLogCap > 0) {
        serverLogOut[0] = '\0';
    }
    if (pipe(readyPipe) != 0) {
        return false;
    }
    logFd = mkstemp(logTmpl);
    if (logFd < 0) {
        (void)close(readyPipe[0]);
        (void)close(readyPipe[1]);
        return false;
    }
    (void)unlink(logTmpl);

    pid_t serverPid = fork();
    if (serverPid < 0) {
        (void)close(readyPipe[0]);
        (void)close(readyPipe[1]);
        (void)close(logFd);
        return false;
    }
    if (serverPid == 0) {
        (void)close(readyPipe[0]);
        (void)dup2(logFd, STDOUT_FILENO);
        (void)dup2(logFd, STDERR_FILENO);
        (void)close(logFd);
        g_serverReadyFd = readyPipe[1];
        g_msgCbSetCount = 0;
        g_lastMsgCbSet = NULL;
        g_msgCbRealCallOk = false;
        STUB_REPLACE(CreateTCPListenSocket, STUB_CreateTCPListenSocket);
        STUB_REPLACE(HITLS_CFG_SetMsgCb, STUB_RecordSetMsgCb);
        int ret = RunServer((int)serverArgc, serverArgv);
        (void)fflush(stdout);
        (void)fflush(stderr);
        if (g_serverReadyFd >= 0) {
            (void)close(g_serverReadyFd);
        }
        bool cbOk = expectMsgCb
            ? (g_msgCbSetCount == 1u && g_lastMsgCbSet == APP_MsgCallback && g_msgCbRealCallOk)
            : (g_msgCbSetCount == 0u && g_lastMsgCbSet == NULL);
        _exit((ret == HITLS_APP_SUCCESS && cbOk) ? EXIT_SUCCESS : EXIT_FAILURE);
    }

    (void)close(readyPipe[1]);
    int32_t boundPort = -1;
    if (!WaitForServerReady(readyPipe[0], &boundPort)) {
        (void)close(readyPipe[0]);
        (void)close(logFd);
        StopServer(serverPid);
        return false;
    }
    (void)close(readyPipe[0]);

    int64_t startMs = 0;
    if (!AppTestMonotonicMs(&startMs)) {
        (void)close(logFd);
        StopServer(serverPid);
        return false;
    }
    bool clientOk = false;
    int fd = -1;
    HITLS_Config *cCfg = NULL;
    HITLS_Ctx *cCtx = NULL;
    BSL_UIO *cUio = NULL;
    bool appCtxCreated = false;
#ifdef HITLS_TLS_PROTO_CLOSE_STATE
    bool handshakeOk = false;
#endif

    if (APP_Create_LibCtx() == NULL) {
        goto CLEANUP;
    }
    appCtxCreated = true;
    if (HITLS_CertMethodInit() != HITLS_SUCCESS) {
        goto CLEANUP;
    }
    HITLS_CryptMethodInit();
    AppInitTestRand();

    cCfg = HITLS_CFG_NewTLS13Config();
    if (cCfg == NULL || HITLS_CFG_SetVerifyNoneSupport(cCfg, true) != HITLS_SUCCESS) {
        goto CLEANUP;
    }
#ifdef UT_APP_MTC_P256_PEM_DEPS
    if (sendMtcAnchor) {
        static const uint8_t saAnchor[] = {0x06u, 0x82u, 0xdbu, 0x4eu, 0x03u, 0x01u, 0x03u};
        if (HITLS_CFG_SetMtcSupport(cCfg, true) != HITLS_SUCCESS ||
            HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, saAnchor, sizeof(saAnchor)) != HITLS_SUCCESS) {
            goto CLEANUP;
        }
    }
#else
    (void)sendMtcAnchor;
#endif

    fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons((uint16_t)boundPort),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        goto CLEANUP;
    }
    cCtx = HITLS_New(cCfg);
    cUio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (cCtx == NULL || cUio == NULL ||
        BSL_UIO_Ctrl(cUio, BSL_UIO_SET_FD, (int32_t)sizeof(fd), &fd) != 0 ||
        HITLS_SetUio(cCtx, cUio) != HITLS_SUCCESS) {
        goto CLEANUP;
    }
    BSL_UIO_Free(cUio);
    cUio = NULL;

    if (HITLS_Connect(cCtx) != HITLS_SUCCESS) {
        goto CLEANUP;
    }
#ifdef HITLS_TLS_PROTO_CLOSE_STATE
    handshakeOk = true;
#endif

    int cliFlags = fcntl(fd, F_GETFL, 0);
    int64_t ioStartMs = 0;
    if (cliFlags < 0 || fcntl(fd, F_SETFL, cliFlags | O_NONBLOCK) != 0 || !AppTestMonotonicMs(&ioStartMs)) {
        goto CLEANUP;
    }
    int64_t ioDeadlineMs = ioStartMs + TLS_AUTH_TIMEOUT_MS;

    if (idleClient) {
        /* Stay silent and keep socket open until server hits its bounded deadline and closes,
         * bounded independently on the client side so a hung server never deadlocks the test. */
        uint8_t sink[64];
        uint32_t rl = 0;
        int32_t r = HITLS_REC_NORMAL_RECV_BUF_EMPTY;
        while (r == HITLS_REC_NORMAL_RECV_BUF_EMPTY || r == HITLS_REC_NORMAL_IO_BUSY) {
            r = HITLS_Read(cCtx, sink, sizeof(sink), &rl);
            if (r == HITLS_REC_NORMAL_RECV_BUF_EMPTY || r == HITLS_REC_NORMAL_IO_BUSY) {
                int64_t nowMs = 0;
                if (!AppTestMonotonicMs(&nowMs)) {
                    break;
                }
                int64_t remainMs = ioDeadlineMs - nowMs;
                if (remainMs <= 0) {
                    break;
                }
                int waitMs = (remainMs > 100) ? 100 : (int)remainMs;
                struct pollfd pfd = { .fd = fd, .events = POLLIN };
                int pr = poll(&pfd, 1, waitMs);
                if (pr < 0 && errno != EINTR) {
                    break;
                }
            }
        }
        bool gotShutdown = false;
#ifdef HITLS_TLS_PROTO_CLOSE_STATE
        uint32_t shutdownState = 0;
        gotShutdown = (HITLS_GetShutdownState(cCtx, &shutdownState) == HITLS_SUCCESS &&
            (shutdownState & HITLS_RECEIVED_SHUTDOWN) != 0);
#endif
        clientOk = (rl == 0 && (r == HITLS_CM_LINK_CLOSED || r == HITLS_REC_NORMAL_IO_EOF || gotShutdown));
    } else {
        if (delayBeforeSendMs > 0) {
            (void)usleep(delayBeforeSendMs * 1000u);
        }
        static const char kReq[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        uint32_t wl = 0;
        if (HITLS_Write(cCtx, (const uint8_t *)kReq, (uint32_t)strlen(kReq), &wl) != HITLS_SUCCESS) {
            goto CLEANUP;
        }
        uint32_t total = 0;
        bool readClockOk = true;
        while (respOut != NULL && total + 1u < respCap) {
            uint32_t rl = 0;
            int32_t r = HITLS_Read(cCtx, (uint8_t *)respOut + total, (uint32_t)(respCap - 1u - total), &rl);
            if (r == HITLS_SUCCESS && rl > 0) {
                total += rl;
                continue;
            }
            if (r == HITLS_REC_NORMAL_RECV_BUF_EMPTY || r == HITLS_REC_NORMAL_IO_BUSY) {
                int64_t nowMs = 0;
                if (!AppTestMonotonicMs(&nowMs)) {
                    readClockOk = false;
                    break;
                }
                int64_t remainMs = ioDeadlineMs - nowMs;
                if (remainMs <= 0) {
                    break;
                }
                int waitMs = (remainMs > 100) ? 100 : (int)remainMs;
                struct pollfd pfd = { .fd = fd, .events = POLLIN };
                int pr = poll(&pfd, 1, waitMs);
                if (pr < 0 && errno != EINTR) {
                    break;
                }
                continue;
            }
            break;
        }
        if (respOut != NULL && respCap > 0) {
            respOut[total] = '\0';
        }
        clientOk = (readClockOk && total > 0);
    }

CLEANUP:
    BSL_UIO_Free(cUio);
    if (cCtx != NULL) {
#ifdef HITLS_TLS_PROTO_CLOSE_STATE
        if (handshakeOk && !idleClient) {
            (void)HITLS_Close(cCtx);
        }
#endif
        HITLS_Free(cCtx);
    }
    HITLS_CFG_FreeConfig(cCfg);
    if (fd >= 0) {
        (void)close(fd);
    }
    if (appCtxCreated) {
        HITLS_APP_FreeLibCtx();
    }

    int serverStatus = 0;
    bool serverExited = WaitForServerExit(serverPid, &serverStatus);
    if (!serverExited) {
        StopServer(serverPid);
    }
    bool clockOk = true;
    if (elapsedMsOut != NULL) {
        int64_t endMs = 0;
        if (!AppTestMonotonicMs(&endMs)) {
            clockOk = false;
        } else {
            *elapsedMsOut = endMs - startMs;
        }
    }
    if (serverLogOut != NULL && serverLogCap > 1u && lseek(logFd, 0, SEEK_SET) == 0) {
        size_t logTotal = 0;
        while (logTotal + 1u < serverLogCap) {
            ssize_t n = read(logFd, serverLogOut + logTotal, serverLogCap - 1u - logTotal);
            if (n > 0) {
                logTotal += (size_t)n;
                continue;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        serverLogOut[logTotal] = '\0';
    }
    (void)close(logFd);
    return clockOk && clientOk && serverExited && WIFEXITED(serverStatus) && WEXITSTATUS(serverStatus) == EXIT_SUCCESS;
}
#endif /* UT_APP_SERVER_MSG_CB_DEPS */

/**
 * @test   UT_HITLS_APP_ServerMsgCbAndResponse_TC001
 * @spec   PR 1994 C21 / C26 / T4.3
 * @title  Verify s_server msgCb opt-in output, default response (no demo HTML), and bounded read deadline.
 * @precon Requires HITLS_TLS_FEATURE_INDICATOR plus ordinary TLS 1.3 RSA PEM or MTC P-256 PEM prerequisites.
 * @brief  1. Launch ordinary s_server without -msg, with -msg, with delayed client, and with idle client.
 *         2. When HITLS_TLS_MTC and ECDSA P-256 PEM are enabled, launch MTC s_server without -msg and with -msg.
 * @expect Without -msg, HITLS_CFG_SetMsgCb is never called and no protocol trace is printed; with -msg,
 *         APP_MsgCallback is installed and emits real handshake trace; delayed clients receive "Hello World!",
 *         idle clients terminate cleanly within the single monotonic deadline, and demo HTML/CH_RAW never appear.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_ServerMsgCbAndResponse_TC001(void)
{
#ifndef UT_APP_SERVER_MSG_CB_DEPS
    SKIP_TEST();
#else
    char resp[4096] = {0};
    const size_t srvLogCap = 65536u;
    char *srvLog = (char *)calloc(1u, srvLogCap);
    ASSERT_TRUE(srvLog != NULL);

#ifdef UT_APP_TLS13_RSA_PEM_DEPS
    int64_t elapsedMs = 0;

    /* 1. Ordinary s_server without -msg */
    char *ordNoMsg[] = {
        "s_server", "-accept", TLS_AUTH_BIND_PLACEHOLDER, "-tls1_3",
        "-cert", TLS_AUTH_SERVER_CERT, "-key", TLS_AUTH_SERVER_KEY,
        "-noverify", "-accept_once", "-quiet"
    };
    ASSERT_TRUE(RunServerHttpProbeEx(ordNoMsg, sizeof(ordNoMsg) / sizeof(ordNoMsg[0]),
        false, false, 0, false, resp, sizeof(resp), srvLog, srvLogCap, NULL));
    ASSERT_TRUE(strstr(resp, "Hello World!") != NULL);
    ASSERT_TRUE(strstr(resp, "<!DOCTYPE html>") == NULL);
    ASSERT_TRUE(strstr(srvLog, "Server <<< ClientHello") == NULL);

    /* 2. Ordinary s_server with -msg: callback installed AND emits real handshake trace */
    char *ordWithMsg[] = {
        "s_server", "-accept", TLS_AUTH_BIND_PLACEHOLDER, "-tls1_3",
        "-cert", TLS_AUTH_SERVER_CERT, "-key", TLS_AUTH_SERVER_KEY,
        "-msg", "-noverify", "-accept_once", "-quiet"
    };
    ASSERT_TRUE(RunServerHttpProbeEx(ordWithMsg, sizeof(ordWithMsg) / sizeof(ordWithMsg[0]),
        true, false, 0, false, resp, sizeof(resp), srvLog, srvLogCap, NULL));
    ASSERT_TRUE(strstr(resp, "Hello World!") != NULL);
    ASSERT_TRUE(strstr(resp, "<!DOCTYPE html>") == NULL);
    ASSERT_TRUE(strstr(srvLog, "Server <<< ClientHello ") != NULL);
    ASSERT_TRUE(strstr(srvLog, "Server >>> ServerHello ") != NULL);
    ASSERT_TRUE(strstr(srvLog, "Server >>> Certificate ") != NULL);
    ASSERT_TRUE(strstr(srvLog, "Server >>> CertificateVerify ") != NULL);

    /* 3. Delayed client (80ms after handshake) still receives "Hello World!" */
    ASSERT_TRUE(RunServerHttpProbeEx(ordNoMsg, sizeof(ordNoMsg) / sizeof(ordNoMsg[0]),
        false, false, 80, false, resp, sizeof(resp), srvLog, srvLogCap, NULL));
    ASSERT_TRUE(strstr(resp, "Hello World!") != NULL);

    /* 4. Idle client (sends nothing) causes server to exit cleanly within the single ~2s monotonic deadline */
    ASSERT_TRUE(RunServerHttpProbeEx(ordNoMsg, sizeof(ordNoMsg) / sizeof(ordNoMsg[0]),
        false, false, 0, true, resp, sizeof(resp), srvLog, srvLogCap, &elapsedMs));
    ASSERT_TRUE(elapsedMs >= 1500 && elapsedMs < 4500);
#endif

#ifdef UT_APP_MTC_P256_PEM_DEPS
    static const char kSaCert[] = "../testdata/cert/mtc/standalone_mtc.pem";
    static const char kMtcKey[] = "../testdata/cert/mtc/mtc_server.key";

    /* 5. MTC s_server without -msg: must NOT register msgCb and must NOT return demo HTML */
    char *mtcNoMsg[] = {
        "s_server", "-accept", TLS_AUTH_BIND_PLACEHOLDER, "-tls1_3",
        "--mtc", "--mtc_cert", (char *)kSaCert, "--mtc_key", (char *)kMtcKey,
        "-noverify", "-accept_once", "-quiet"
    };
    ASSERT_TRUE(RunServerHttpProbeEx(mtcNoMsg, sizeof(mtcNoMsg) / sizeof(mtcNoMsg[0]),
        false, true, 0, false, resp, sizeof(resp), srvLog, srvLogCap, NULL));
    ASSERT_TRUE(strstr(resp, "Hello World!") != NULL);
    ASSERT_TRUE(strstr(resp, "<!DOCTYPE html>") == NULL);
    ASSERT_TRUE(strstr(resp, "CH_RAW") == NULL);
    ASSERT_TRUE(strstr(resp, "Merkle Tree Certificates") == NULL);
    ASSERT_TRUE(strstr(srvLog, "Server <<< ClientHello") == NULL);

    /* 6. MTC s_server with -msg: registers APP_MsgCallback, emits trace, still returns ordinary response */
    char *mtcWithMsg[] = {
        "s_server", "-accept", TLS_AUTH_BIND_PLACEHOLDER, "-tls1_3",
        "--mtc", "--mtc_cert", (char *)kSaCert, "--mtc_key", (char *)kMtcKey,
        "-msg", "-noverify", "-accept_once", "-quiet"
    };
    ASSERT_TRUE(RunServerHttpProbeEx(mtcWithMsg, sizeof(mtcWithMsg) / sizeof(mtcWithMsg[0]),
        true, true, 0, false, resp, sizeof(resp), srvLog, srvLogCap, NULL));
    ASSERT_TRUE(strstr(resp, "Hello World!") != NULL);
    ASSERT_TRUE(strstr(resp, "<!DOCTYPE html>") == NULL);
    ASSERT_TRUE(strstr(resp, "CH_RAW") == NULL);
    ASSERT_TRUE(strstr(srvLog, "Server <<< ClientHello") != NULL);
    ASSERT_TRUE(strstr(srvLog, "trust_anchors") != NULL);
#endif

EXIT:
    free(srvLog);
    return;
#endif
}
/* END_CASE */

#ifdef UT_APP_PKI_ERR_STACK_DEPS
STUB_DEFINE_RET2(void *, BSL_SAL_Calloc, uint32_t, uint32_t);
STUB_DEFINE_RET2(void *, BSL_SAL_Dump, const void *, uint32_t);

static uint32_t g_pkiListNodeFailCountdown = 0;
static uint32_t g_pkiListNodeFailHits = 0;
static uint32_t g_pkiListNodeTotalCalls = 0;
static bool g_pkiFailExtEntryDump = false;
static bool g_pkiArmListNodeFailOnExtDump = false;
static uint32_t g_pkiExtDumpHits = 0;
#if defined(HITLS_CRYPTO_KEY_DECODE_CHAIN) && defined(HITLS_CRYPTO_CODECS) && defined(HITLS_CRYPTO_PROVIDER)
static bool g_pkiWatchDecodePool = false;
static bool g_pkiInDecodePool = false;
static uint32_t g_pkiDecNodeFailCountdown = 0;
static uint32_t g_pkiDecNodeArmListCountdown = 0;
static uint32_t g_pkiDecNodeHits = 0;
#endif

static void *StubPkiListNodeCalloc(uint32_t num, uint32_t size)
{
    if (num == 1u && size == sizeof(BslListNode)) {
        g_pkiListNodeTotalCalls++;
        if (g_pkiListNodeFailCountdown > 0u) {
            g_pkiListNodeFailCountdown--;
            if (g_pkiListNodeFailCountdown == 0u) {
                g_pkiListNodeFailHits++;
                return NULL;
            }
        }
    }
#if defined(HITLS_CRYPTO_KEY_DECODE_CHAIN) && defined(HITLS_CRYPTO_CODECS) && defined(HITLS_CRYPTO_PROVIDER)
    if (g_pkiWatchDecodePool && num == 1u && size == sizeof(CRYPT_DECODER_PoolCtx)) {
        g_pkiInDecodePool = true;
    }
    if (g_pkiInDecodePool && num == 1u && size == sizeof(CRYPT_DECODER_Node)) {
        g_pkiDecNodeHits++;
        if (g_pkiDecNodeFailCountdown > 0u) {
            g_pkiDecNodeFailCountdown--;
            if (g_pkiDecNodeFailCountdown == 0u) {
                return NULL;
            }
        }
        if (g_pkiDecNodeArmListCountdown > 0u) {
            g_pkiDecNodeArmListCountdown--;
            if (g_pkiDecNodeArmListCountdown == 0u) {
                g_pkiListNodeFailCountdown = 1u;
            }
        }
    }
#endif
    real_BSL_SAL_Calloc_func_t realCalloc = get_real_BSL_SAL_Calloc();
    return realCalloc == NULL ? NULL : realCalloc(num, size);
}

static void *StubPkiExtEntryDump(const void *src, uint32_t size)
{
    if (size == sizeof(HITLS_X509_ExtEntry)) {
        g_pkiExtDumpHits++;
        if (g_pkiFailExtEntryDump) {
            g_pkiFailExtEntryDump = false;
            return NULL;
        }
        if (g_pkiArmListNodeFailOnExtDump) {
            g_pkiArmListNodeFailOnExtDump = false;
            g_pkiListNodeFailCountdown = 1u;
        }
    }
    real_BSL_SAL_Dump_func_t realDump = get_real_BSL_SAL_Dump();
    return realDump == NULL ? NULL : realDump(src, size);
}

static bool FindBytesPattern(const uint8_t *buf, uint32_t bufLen, const uint8_t *pat, uint32_t patLen,
    uint32_t *offsetOut)
{
    if (buf == NULL || pat == NULL || patLen == 0u || bufLen < patLen || offsetOut == NULL) {
        return false;
    }
    for (uint32_t i = 0u; i + patLen <= bufLen; i++) {
        if (memcmp(buf + i, pat, patLen) == 0) {
            *offsetOut = i;
            return true;
        }
    }
    return false;
}
#endif

/**
 * @test   UT_HITLS_APP_PkiErrStackAndClone_TC001
 * @spec   PR 1994 Phase 4 error-stack single-push & StoreClone status propagation
 * @title  Verify single-push error discipline and exact error propagation across StoreClone, X.509 extensions, CSR, and CRL.
 * @precon HITLS_PKI_X509_VFY, HITLS_PKI_X509_CRT_PARSE, HITLS_PKI_X509_CSR_PARSE, and HITLS_PKI_X509_CRL_PARSE enabled.
 * @brief  1. Populate a store with a CA cert, CRL, and CA path, and fail each cloned list-node allocation during
 *            HITLS_X509_StoreCtxDetachStore.
 *         2. Fail BSL_SAL_Dump and BSL_LIST_AddElement allocations during extension parsing in HITLS_X509_CertParseFile.
 *         3. Parse a CSR with an invalid RDN tag (SET->SEQUENCE) and a CRL with an invalid issuer tag (PrintableString->OCTET STRING)
 *            and invalid UTCTime month (13).
 * @expect Every failure returns the exact underlying status code (including BSL_LIST_MALLOC_FAIL from StoreCtxDetachStore)
 *         and pushes exactly one entry onto the BSL error stack.
 */
/* BEGIN_CASE */
void UT_HITLS_APP_PkiErrStackAndClone_TC001(void)
{
#ifndef UT_APP_PKI_ERR_STACK_DEPS
    SKIP_TEST();
#else
    HITLS_X509_StoreCtx *storeCtx = NULL;
    HITLS_X509_StoreCtx *insertStoreCtx = NULL;
    HITLS_Config *insertTlsCfg = NULL;
    HITLS_X509_Cert *caCert = NULL;
    HITLS_X509_Cert *extFailCert = NULL;
    HITLS_X509_Crl *validCrl = NULL;
    HITLS_X509_Csr *badCsr = NULL;
    HITLS_X509_Crl *badCrl = NULL;
    uint8_t *csrRaw = NULL;
    uint32_t csrRawLen = 0;
    uint8_t *crlRaw = NULL;
    uint32_t crlRawLen = 0;
#ifdef HITLS_PKI_X509_CSR_ATTR
    uint8_t *attrCsrRaw = NULL;
    uint32_t attrCsrRawLen = 0;
#endif
#ifdef HITLS_PKI_PKCS12_PARSE
    HITLS_X509_Attrs *p12Attrs = NULL;
    BSL_ASN1_List *p12BagList = NULL;
    HITLS_PKCS12 *badP12 = NULL;
#endif
#if defined(HITLS_CRYPTO_KEY_DECODE_CHAIN) && defined(HITLS_CRYPTO_CODECS) && defined(HITLS_CRYPTO_PROVIDER)
    uint8_t *caPemRaw = NULL;
    uint32_t caPemRawLen = 0;
#endif
#ifdef HITLS_CRYPTO_RSA
    uint8_t *pssCertRaw = NULL;
    uint32_t pssCertRawLen = 0;
    uint8_t *pssCrlRaw = NULL;
    uint32_t pssCrlRawLen = 0;
#endif

    ASSERT_EQ(CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_BSL | CRYPT_EAL_INIT_LOCK |
        CRYPT_EAL_INIT_PROVIDER), CRYPT_SUCCESS);
    AppInitTestRand();
    ASSERT_EQ(HITLS_CertMethodInit(), HITLS_SUCCESS);
    HITLS_CryptMethodInit();
    ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, TLS_AUTH_CA, &caCert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CrlParseFile(BSL_FORMAT_ASN1, "../testdata/cert/ed25519/ed25519.crl.der", &validCrl),
        HITLS_PKI_SUCCESS);

    storeCtx = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(storeCtx != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, caCert, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_SET_CRL, validCrl, 0), HITLS_PKI_SUCCESS);
#ifdef HITLS_PKI_X509_VFY_LOCATION
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_ADD_CA_PATH, (void *)"/tmp", 4u),
        HITLS_PKI_SUCCESS);
#endif

#ifdef HITLS_BSL_ERR
    /* Warm up thread-local error stack before injecting BSL_SAL_Calloc failures */
    BSL_ERR_ClearError();
    BSL_ERR_PushError(BSL_MALLOC_FAIL, __FILE__, __LINE__);
    BSL_ERR_ClearError();
#endif

    /* 1. StoreClone list-node allocation failure on certs (1), crls (2), and caPaths (3):
     *    HITLS_X509_StoreCtxDetachStore propagates BSL_LIST_MALLOC_FAIL and pushes it once */
#ifdef HITLS_PKI_X509_VFY_LOCATION
    const uint32_t maxCloneLists = 3u;
#else
    const uint32_t maxCloneLists = 2u;
#endif
    for (uint32_t failHit = 1u; failHit <= maxCloneLists; failHit++) {
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        g_pkiListNodeFailCountdown = failHit;
        g_pkiListNodeFailHits = 0;
        STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
        int32_t detachRet = HITLS_X509_StoreCtxDetachStore(storeCtx);
        STUB_RESTORE(BSL_SAL_Calloc);
        ASSERT_EQ(g_pkiListNodeFailHits, 1u);
        ASSERT_EQ(detachRet, BSL_LIST_MALLOC_FAIL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_LIST_MALLOC_FAIL);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
    }
    /* Positive control: StoreCtxDetachStore still succeeds after failed attempts */
    ASSERT_EQ(HITLS_X509_StoreCtxDetachStore(storeCtx), HITLS_PKI_SUCCESS);

    /* 2. Extension item allocation failures in HITLS_X509_AddListItemDefault + ParseExtAsnItem:
     *    2a. BSL_SAL_Dump failure -> single BSL_MALLOC_FAIL */
#ifdef HITLS_BSL_ERR
    BSL_ERR_ClearError();
#endif
    g_pkiFailExtEntryDump = true;
    g_pkiArmListNodeFailOnExtDump = false;
    g_pkiExtDumpHits = 0;
    STUB_REPLACE(BSL_SAL_Dump, StubPkiExtEntryDump);
    int32_t dumpFailRet = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, TLS_AUTH_CA, &extFailCert);
    STUB_RESTORE(BSL_SAL_Dump);
    ASSERT_EQ(g_pkiExtDumpHits, 1u);
    ASSERT_TRUE(extFailCert == NULL);
    ASSERT_EQ(dumpFailRet, BSL_MALLOC_FAIL);
#ifdef HITLS_BSL_ERR
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_MALLOC_FAIL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

    /*    2b. BSL_LIST_AddElement node calloc failure -> single BSL_LIST_MALLOC_FAIL */
#ifdef HITLS_BSL_ERR
    BSL_ERR_ClearError();
#endif
    g_pkiFailExtEntryDump = false;
    g_pkiArmListNodeFailOnExtDump = true;
    g_pkiListNodeFailCountdown = 0;
    g_pkiListNodeFailHits = 0;
    g_pkiExtDumpHits = 0;
    STUB_REPLACE(BSL_SAL_Dump, StubPkiExtEntryDump);
    STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
    int32_t listFailRet = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, TLS_AUTH_CA, &extFailCert);
    STUB_RESTORE(BSL_SAL_Calloc);
    STUB_RESTORE(BSL_SAL_Dump);
    ASSERT_EQ(g_pkiExtDumpHits, 1u);
    ASSERT_EQ(g_pkiListNodeFailHits, 1u);
    ASSERT_TRUE(extFailCert == NULL);
    ASSERT_EQ(listFailRet, BSL_LIST_MALLOC_FAIL);
#ifdef HITLS_BSL_ERR
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_LIST_MALLOC_FAIL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

    /* 3. CSR subject RDN SET -> SEQUENCE mutation: single error push */
    ASSERT_EQ(BSL_SAL_ReadFile("../testdata/cert/asn1/rsa_sha_csr/rsa_sh256.csr.der", &csrRaw, &csrRawLen),
        BSL_SUCCESS);
    {
        static const uint8_t kCsrRdnPat[] = {
            0x31u, 0x0bu, 0x30u, 0x09u, 0x06u, 0x03u, 0x55u, 0x04u, 0x06u, 0x13u, 0x02u, 'C', 'N'
        };
        uint32_t off = 0;
        ASSERT_TRUE(FindBytesPattern(csrRaw, csrRawLen, kCsrRdnPat, sizeof(kCsrRdnPat), &off));
        csrRaw[off] = 0x30u; /* SET -> SEQUENCE */
        BSL_Buffer csrBuf = {csrRaw, csrRawLen};
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t csrRet = HITLS_X509_CsrParseBuff(BSL_FORMAT_ASN1, &csrBuf, &badCsr);
        ASSERT_EQ(csrRet, BSL_ASN1_ERR_MISMATCH_TAG);
        ASSERT_TRUE(badCsr == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_ASN1_ERR_MISMATCH_TAG);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
    }

    /* 4. CRL issuer string tag PrintableString -> OCTET STRING mutation: single HITLS_X509_ERR_PARSE_STR push */
    ASSERT_EQ(BSL_SAL_ReadFile("../testdata/cert/ed25519/ed25519.crl.der", &crlRaw, &crlRawLen), BSL_SUCCESS);
    {
        static const uint8_t kCrlIssuerPat[] = {
            0x06u, 0x03u, 0x55u, 0x04u, 0x06u, 0x13u, 0x02u, 'C', 'N'
        };
        uint32_t off = 0;
        ASSERT_TRUE(FindBytesPattern(crlRaw, crlRawLen, kCrlIssuerPat, sizeof(kCrlIssuerPat), &off));
        crlRaw[off + 5u] = 0x04u; /* PrintableString -> OCTET STRING */
        BSL_Buffer crlBuf = {crlRaw, crlRawLen};
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t crlIssuerRet = HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &crlBuf, &badCrl);
        ASSERT_EQ(crlIssuerRet, HITLS_X509_ERR_PARSE_STR);
        ASSERT_TRUE(badCrl == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_X509_ERR_PARSE_STR);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
        crlRaw[off + 5u] = 0x13u; /* restore PrintableString */

        /* 5. CRL thisUpdate UTCTime invalid month (13): single BSL_ASN1_ERR_CHECK_TIME push */
        static const uint8_t kCrlTimePat[] = {
            0x17u, 0x0du, '2', '5', '0', '3', '2', '2', '0', '9', '4', '7', '5', '2', 'Z'
        };
        uint32_t timeOff = 0;
        ASSERT_TRUE(FindBytesPattern(crlRaw, crlRawLen, kCrlTimePat, sizeof(kCrlTimePat), &timeOff));
        crlRaw[timeOff + 4u] = '1';
        crlRaw[timeOff + 5u] = '3';
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t crlTimeRet = HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &crlBuf, &badCrl);
        ASSERT_EQ(crlTimeRet, BSL_ASN1_ERR_CHECK_TIME);
        ASSERT_TRUE(badCrl == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_ASN1_ERR_CHECK_TIME);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
    }

    /* 6. Final cert and CRL bundle node allocation failures (X509_ParseAndAddRes):
     *    measure total BslListNode allocations on a clean parse, then fail the final node */
    {
        HITLS_X509_Cert *probeCert = NULL;
        g_pkiListNodeFailCountdown = 0;
        g_pkiListNodeTotalCalls = 0;
        STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
        ASSERT_EQ(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, TLS_AUTH_CA, &probeCert), HITLS_PKI_SUCCESS);
        STUB_RESTORE(BSL_SAL_Calloc);
        HITLS_X509_CertFree(probeCert);
        uint32_t certNodeCount = g_pkiListNodeTotalCalls;
        ASSERT_TRUE(certNodeCount > 0u);

#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        g_pkiListNodeFailCountdown = certNodeCount;
        g_pkiListNodeFailHits = 0;
        STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
        int32_t bundleCertRet = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, TLS_AUTH_CA, &extFailCert);
        STUB_RESTORE(BSL_SAL_Calloc);
        ASSERT_EQ(g_pkiListNodeFailHits, 1u);
        ASSERT_TRUE(extFailCert == NULL);
        ASSERT_EQ(bundleCertRet, BSL_LIST_MALLOC_FAIL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_LIST_MALLOC_FAIL);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

        HITLS_X509_Crl *probeCrl = NULL;
        g_pkiListNodeFailCountdown = 0;
        g_pkiListNodeTotalCalls = 0;
        STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
        ASSERT_EQ(HITLS_X509_CrlParseFile(BSL_FORMAT_ASN1, "../testdata/cert/ed25519/ed25519.crl.der", &probeCrl),
            HITLS_PKI_SUCCESS);
        STUB_RESTORE(BSL_SAL_Calloc);
        HITLS_X509_CrlFree(probeCrl);
        uint32_t crlNodeCount = g_pkiListNodeTotalCalls;
        ASSERT_TRUE(crlNodeCount > 0u);

#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        g_pkiListNodeFailCountdown = crlNodeCount;
        g_pkiListNodeFailHits = 0;
        STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
        int32_t bundleCrlRet = HITLS_X509_CrlParseFile(BSL_FORMAT_ASN1,
            "../testdata/cert/ed25519/ed25519.crl.der", &badCrl);
        STUB_RESTORE(BSL_SAL_Calloc);
        ASSERT_EQ(g_pkiListNodeFailHits, 1u);
        ASSERT_TRUE(badCrl == NULL);
        ASSERT_EQ(bundleCrlRet, BSL_LIST_MALLOC_FAIL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_LIST_MALLOC_FAIL);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
    }

    /* 7. Store CA, CRL, CA-path insertion and HITLS_CFG_AddCertToStore node failures -> single BSL_LIST_MALLOC_FAIL */
    insertStoreCtx = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(insertStoreCtx != NULL);
#ifdef HITLS_BSL_ERR
    BSL_ERR_ClearError();
#endif
    g_pkiListNodeFailCountdown = 1u;
    g_pkiListNodeFailHits = 0;
    STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
    int32_t insCaRet = HITLS_X509_StoreCtxCtrl(insertStoreCtx, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, caCert, 0);
    STUB_RESTORE(BSL_SAL_Calloc);
    ASSERT_EQ(g_pkiListNodeFailHits, 1u);
    ASSERT_EQ(insCaRet, BSL_LIST_MALLOC_FAIL);
#ifdef HITLS_BSL_ERR
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_LIST_MALLOC_FAIL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

#ifdef HITLS_BSL_ERR
    BSL_ERR_ClearError();
#endif
    g_pkiListNodeFailCountdown = 1u;
    g_pkiListNodeFailHits = 0;
    STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
    int32_t insCrlRet = HITLS_X509_StoreCtxCtrl(insertStoreCtx, HITLS_X509_STORECTX_SET_CRL, validCrl, 0);
    STUB_RESTORE(BSL_SAL_Calloc);
    ASSERT_EQ(g_pkiListNodeFailHits, 1u);
    ASSERT_EQ(insCrlRet, BSL_LIST_MALLOC_FAIL);
#ifdef HITLS_BSL_ERR
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_LIST_MALLOC_FAIL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

#ifdef HITLS_PKI_X509_VFY_LOCATION
#ifdef HITLS_BSL_ERR
    BSL_ERR_ClearError();
#endif
    g_pkiListNodeFailCountdown = 1u;
    g_pkiListNodeFailHits = 0;
    STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
    int32_t insPathRet = HITLS_X509_StoreCtxCtrl(insertStoreCtx, HITLS_X509_STORECTX_ADD_CA_PATH,
        (void *)"/tmp", 4u);
    STUB_RESTORE(BSL_SAL_Calloc);
    ASSERT_EQ(g_pkiListNodeFailHits, 1u);
    ASSERT_EQ(insPathRet, BSL_LIST_MALLOC_FAIL);
#ifdef HITLS_BSL_ERR
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_LIST_MALLOC_FAIL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
#endif

    insertTlsCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(insertTlsCfg != NULL);
#ifdef HITLS_BSL_ERR
    BSL_ERR_ClearError();
#endif
    g_pkiListNodeFailCountdown = 1u;
    g_pkiListNodeFailHits = 0;
    STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
    int32_t cfgAddCaRet = HITLS_CFG_AddCertToStore(insertTlsCfg, caCert, TLS_CERT_STORE_TYPE_DEFAULT, true);
    STUB_RESTORE(BSL_SAL_Calloc);
    ASSERT_EQ(g_pkiListNodeFailHits, 1u);
    ASSERT_EQ(cfgAddCaRet, BSL_LIST_MALLOC_FAIL);
#ifdef HITLS_BSL_ERR
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_LIST_MALLOC_FAIL);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

    /* 8. CSR attribute node allocation failure and malformed attribute parse (custom_ext_csr.der) */
#ifdef HITLS_PKI_X509_CSR_ATTR
    {
        static const char kAttrCsrPath[] = "../testdata/cert/asn1/csrcheck/custom_ext_csr.der";
        HITLS_X509_Csr *probeCsr = NULL;
        g_pkiListNodeFailCountdown = 0;
        g_pkiListNodeTotalCalls = 0;
        STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
        ASSERT_EQ(HITLS_X509_CsrParseFile(BSL_FORMAT_ASN1, kAttrCsrPath, &probeCsr), HITLS_PKI_SUCCESS);
        STUB_RESTORE(BSL_SAL_Calloc);
        HITLS_X509_CsrFree(probeCsr);
        uint32_t csrNodeCount = g_pkiListNodeTotalCalls;
        ASSERT_TRUE(csrNodeCount > 0u);

#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        g_pkiListNodeFailCountdown = csrNodeCount;
        g_pkiListNodeFailHits = 0;
        STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
        int32_t csrNodeRet = HITLS_X509_CsrParseFile(BSL_FORMAT_ASN1, kAttrCsrPath, &badCsr);
        STUB_RESTORE(BSL_SAL_Calloc);
        ASSERT_EQ(g_pkiListNodeFailHits, 1u);
        ASSERT_TRUE(badCsr == NULL);
        ASSERT_EQ(csrNodeRet, BSL_LIST_MALLOC_FAIL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_LIST_MALLOC_FAIL);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

        ASSERT_EQ(BSL_SAL_ReadFile(kAttrCsrPath, &attrCsrRaw, &attrCsrRawLen), BSL_SUCCESS);
        ASSERT_TRUE(attrCsrRawLen > 390u && attrCsrRaw[390u] == 0x31u);
        attrCsrRaw[390u] = 0x30u;
        BSL_Buffer attrCsrBuf = {attrCsrRaw, attrCsrRawLen};
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t attrParseRet = HITLS_X509_CsrParseBuff(BSL_FORMAT_ASN1, &attrCsrBuf, &badCsr);
        ASSERT_EQ(attrParseRet, HITLS_X509_ERR_PARSE_ATTR_BUF);
        ASSERT_TRUE(badCsr == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_X509_ERR_PARSE_ATTR_BUF);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
    }
#endif

    /* 9. RSA-PSS signAlg parameter parse error on cert and CRL -> single CRYPT_DECODE_ERR_RSSPSS push */
#ifdef HITLS_CRYPTO_RSA
    {
        ASSERT_EQ(BSL_SAL_ReadFile("../testdata/cert/asn1/rsa_pss_cert/ca.der", &pssCertRaw, &pssCertRawLen),
            BSL_SUCCESS);
        ASSERT_TRUE(pssCertRawLen > 52u && pssCertRaw[52u] == 0x30u);
        pssCertRaw[52u] = 0x31u;
        BSL_Buffer pssCertBuf = {pssCertRaw, pssCertRawLen};
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t pssCertRet = HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &pssCertBuf, &extFailCert);
        ASSERT_EQ(pssCertRet, CRYPT_DECODE_ERR_RSSPSS);
        ASSERT_TRUE(extFailCert == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), CRYPT_DECODE_ERR_RSSPSS);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

        ASSERT_EQ(BSL_SAL_ReadFile("../testdata/cert/asn1/rsa_pss_crl/pss_v2.der", &pssCrlRaw, &pssCrlRawLen),
            BSL_SUCCESS);
        ASSERT_TRUE(pssCrlRawLen > 27u && pssCrlRaw[27u] == 0x30u);
        pssCrlRaw[27u] = 0x31u;
        BSL_Buffer pssCrlBuf = {pssCrlRaw, pssCrlRawLen};
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t pssCrlRet = HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &pssCrlBuf, &badCrl);
        ASSERT_EQ(pssCrlRet, CRYPT_DECODE_ERR_RSSPSS);
        ASSERT_TRUE(badCrl == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), CRYPT_DECODE_ERR_RSSPSS);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
    }
#endif

    /* 10. First-block PEM decoder errors vs absent PEM header:
     *     present CERTIFICATE / X509 CRL header with invalid base64 propagates single BSL_BASE64_INVALID;
     *     absent matching header returns single HITLS_X509_ERR_PARSE_NO_ELEMENT */
#ifdef HITLS_BSL_PEM
    {
        static const char kBadFirstCertPem[] =
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        BSL_Buffer badFirstCertBuf = {
            (uint8_t *)(uintptr_t)kBadFirstCertPem, (uint32_t)(sizeof(kBadFirstCertPem) - 1u)
        };
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t firstCertRet = HITLS_X509_CertParseBuff(BSL_FORMAT_PEM, &badFirstCertBuf, &extFailCert);
        ASSERT_EQ(firstCertRet, BSL_BASE64_INVALID_CHARACTER);
        ASSERT_TRUE(extFailCert == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_BASE64_INVALID_CHARACTER);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

        static const char kBadFirstCrlPem[] =
            "-----BEGIN X509 CRL-----\n!!!!\n-----END X509 CRL-----\n";
        BSL_Buffer badFirstCrlBuf = {
            (uint8_t *)(uintptr_t)kBadFirstCrlPem, (uint32_t)(sizeof(kBadFirstCrlPem) - 1u)
        };
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t firstCrlRet = HITLS_X509_CrlParseBuff(BSL_FORMAT_PEM, &badFirstCrlBuf, &badCrl);
        ASSERT_EQ(firstCrlRet, BSL_BASE64_INVALID_CHARACTER);
        ASSERT_TRUE(badCrl == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_BASE64_INVALID_CHARACTER);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

        static const char kNoCertHeaderPem[] =
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
        BSL_Buffer noHdrBuf = {
            (uint8_t *)(uintptr_t)kNoCertHeaderPem, (uint32_t)(sizeof(kNoCertHeaderPem) - 1u)
        };
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t noHdrRet = HITLS_X509_CertParseBuff(BSL_FORMAT_PEM, &noHdrBuf, &extFailCert);
        ASSERT_EQ(noHdrRet, HITLS_X509_ERR_PARSE_NO_ELEMENT);
        ASSERT_TRUE(extFailCert == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_X509_ERR_PARSE_NO_ELEMENT);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
    }
#endif

    /* 11. PKCS12 SafeBag attribute callback & SafeBag/SafeContents caller single-push regressions */
#ifdef HITLS_PKI_PKCS12_PARSE
    {
        static uint8_t kUnknownP12Attr[] = {
            0x30u, 0x08u, 0x06u, 0x02u, 0x2au, 0x03u, 0x31u, 0x02u, 0x05u, 0x00u
        };
        BSL_ASN1_Buffer attrAsn = {
            BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET, sizeof(kUnknownP12Attr), kUnknownP12Attr
        };
        p12Attrs = HITLS_X509_AttrsNew();
        ASSERT_TRUE(p12Attrs != NULL);
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t p12AttrRet = HITLS_PKCS12_ParseSafeBagAttr(&attrAsn, p12Attrs);
        ASSERT_EQ(p12AttrRet, HITLS_PKCS12_ERR_INVALID_SAFEBAG_ATTRIBUTES);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_PKCS12_ERR_INVALID_SAFEBAG_ATTRIBUTES);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

        /* Valid localKeyId attribute with list-node calloc failure -> single BSL_LIST_MALLOC_FAIL */
        static uint8_t kLocalKeyIdAttr[] = {
            0x30u, 0x11u, 0x06u, 0x09u, 0x2au, 0x86u, 0x48u, 0x86u, 0xf7u, 0x0du, 0x01u, 0x09u, 0x15u,
            0x31u, 0x04u, 0x04u, 0x02u, 0x01u, 0x02u
        };
        BSL_ASN1_Buffer lkidAsn = {
            BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET, sizeof(kLocalKeyIdAttr), kLocalKeyIdAttr
        };
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        g_pkiListNodeFailCountdown = 1u;
        g_pkiListNodeFailHits = 0;
        STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
        int32_t p12ListRet = HITLS_PKCS12_ParseSafeBagAttr(&lkidAsn, p12Attrs);
        STUB_RESTORE(BSL_SAL_Calloc);
        ASSERT_EQ(g_pkiListNodeFailHits, 1u);
        ASSERT_EQ(p12ListRet, BSL_LIST_MALLOC_FAIL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_LIST_MALLOC_FAIL);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

        /* Full SafeContents -> ParseSafeBag -> HITLS_PKCS12_ParseSafeBagAttr path: single push */
        static uint8_t kBadAttrSafeContents[] = {
            0x30u, 0x1fu,
            0x30u, 0x1du,
            0x06u, 0x0bu, 0x2au, 0x86u, 0x48u, 0x86u, 0xf7u, 0x0du, 0x01u, 0x0cu, 0x0au, 0x01u, 0x03u,
            0xa0u, 0x02u, 0x05u, 0x00u,
            0x31u, 0x0au, 0x30u, 0x08u, 0x06u, 0x02u, 0x2au, 0x03u, 0x31u, 0x02u, 0x05u, 0x00u
        };
        BSL_Buffer scBuf = {kBadAttrSafeContents, sizeof(kBadAttrSafeContents)};
        p12BagList = BSL_LIST_New(sizeof(HITLS_PKCS12_SafeBag));
        ASSERT_TRUE(p12BagList != NULL);
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t scRet = HITLS_PKCS12_ParseAsn1AddList(&scBuf, p12BagList, BSL_CID_SAFECONTENTSBAG);
        ASSERT_EQ(scRet, HITLS_PKCS12_ERR_INVALID_SAFEBAG_ATTRIBUTES);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_PKCS12_ERR_INVALID_SAFEBAG_ATTRIBUTES);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

        /* Public HITLS_PKCS12_ParseBuff exact-pop regressions:
         * 11a. PFX v3 -> PKCS7 Data -> AuthenticatedSafe -> PKCS7 Data -> kBadAttrSafeContents (MAC verify off) */
        static uint8_t kBadAttrPfx[] = {
            0x30u, 0x48u,
            0x02u, 0x01u, 0x03u,
            0x30u, 0x43u,
            0x06u, 0x09u, 0x2au, 0x86u, 0x48u, 0x86u, 0xf7u, 0x0du, 0x01u, 0x07u, 0x01u,
            0xa0u, 0x36u, 0x04u, 0x34u,
            0x30u, 0x32u,
            0x30u, 0x30u,
            0x06u, 0x09u, 0x2au, 0x86u, 0x48u, 0x86u, 0xf7u, 0x0du, 0x01u, 0x07u, 0x01u,
            0xa0u, 0x23u, 0x04u, 0x21u,
            0x30u, 0x1fu,
            0x30u, 0x1du,
            0x06u, 0x0bu, 0x2au, 0x86u, 0x48u, 0x86u, 0xf7u, 0x0du, 0x01u, 0x0cu, 0x0au, 0x01u, 0x03u,
            0xa0u, 0x02u, 0x05u, 0x00u,
            0x31u, 0x0au, 0x30u, 0x08u, 0x06u, 0x02u, 0x2au, 0x03u, 0x31u, 0x02u, 0x05u, 0x00u
        };
        BSL_Buffer encPwdBuf = {(uint8_t *)(uintptr_t)"", 0};
        HITLS_PKCS12_PwdParam pwdParam = {&encPwdBuf, &encPwdBuf};
        BSL_Buffer badAttrPfxBuf = {kBadAttrPfx, sizeof(kBadAttrPfx)};
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t pfxAttrRet = HITLS_PKCS12_ParseBuff(BSL_FORMAT_ASN1, &badAttrPfxBuf, &pwdParam, &badP12, false);
        ASSERT_EQ(pfxAttrRet, HITLS_PKCS12_ERR_INVALID_SAFEBAG_ATTRIBUTES);
        ASSERT_TRUE(badP12 == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_PKCS12_ERR_INVALID_SAFEBAG_ATTRIBUTES);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

        /* 11b. PFX v3 with malformed AuthenticatedSafe 30 02 05 00 -> single BSL_ASN1_ERR_MISMATCH_TAG */
        static uint8_t kBadAuthSafePfx[] = {
            0x30u, 0x18u,
            0x02u, 0x01u, 0x03u,
            0x30u, 0x13u,
            0x06u, 0x09u, 0x2au, 0x86u, 0x48u, 0x86u, 0xf7u, 0x0du, 0x01u, 0x07u, 0x01u,
            0xa0u, 0x06u, 0x04u, 0x04u,
            0x30u, 0x02u, 0x05u, 0x00u
        };
        BSL_Buffer badAuthSafePfxBuf = {kBadAuthSafePfx, sizeof(kBadAuthSafePfx)};
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t pfxSafeRet = HITLS_PKCS12_ParseBuff(BSL_FORMAT_ASN1, &badAuthSafePfxBuf, &pwdParam, &badP12, false);
        ASSERT_EQ(pfxSafeRet, BSL_ASN1_ERR_MISMATCH_TAG);
        ASSERT_TRUE(badP12 == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_ASN1_ERR_MISMATCH_TAG);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

        /* 11c. Unsupported format push preserved -> single HITLS_PKCS12_ERR_FORMAT_UNSUPPORT */
#ifdef HITLS_BSL_ERR
        BSL_ERR_ClearError();
#endif
        int32_t pfxFmtRet = HITLS_PKCS12_ParseBuff(BSL_FORMAT_PEM, &badAuthSafePfxBuf, &pwdParam, &badP12, false);
        ASSERT_EQ(pfxFmtRet, HITLS_PKCS12_ERR_FORMAT_UNSUPPORT);
        ASSERT_TRUE(badP12 == NULL);
#ifdef HITLS_BSL_ERR
        ASSERT_EQ(BSL_ERR_GetLastError(), HITLS_PKCS12_ERR_FORMAT_UNSUPPORT);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
    }
#endif

    /* 12. Decoder-chain node and path list allocation failures via public HITLS_X509_CertParseBuff:
     *     initial node (k=1) and extension node (k=2) each push exactly once */
#if defined(HITLS_CRYPTO_KEY_DECODE_CHAIN) && defined(HITLS_CRYPTO_CODECS) && defined(HITLS_CRYPTO_PROVIDER)
    {
        ASSERT_EQ(BSL_SAL_ReadFile(TLS_AUTH_CA, &caPemRaw, &caPemRawLen), BSL_SUCCESS);
        BSL_Buffer caPemBuf = {caPemRaw, caPemRawLen};

        for (uint32_t hit = 1u; hit <= 2u; hit++) {
#ifdef HITLS_BSL_ERR
            BSL_ERR_ClearError();
#endif
            g_pkiWatchDecodePool = true;
            g_pkiInDecodePool = false;
            g_pkiDecNodeFailCountdown = hit;
            g_pkiDecNodeArmListCountdown = 0;
            g_pkiListNodeFailCountdown = 0;
            g_pkiDecNodeHits = 0;
            STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
            int32_t decNodeRet = HITLS_X509_CertParseBuff(BSL_FORMAT_PEM, &caPemBuf, &extFailCert);
            STUB_RESTORE(BSL_SAL_Calloc);
            g_pkiWatchDecodePool = false;
            g_pkiInDecodePool = false;
            ASSERT_EQ(g_pkiDecNodeHits, hit);
            ASSERT_TRUE(extFailCert == NULL);
            ASSERT_EQ(decNodeRet, CRYPT_MEM_ALLOC_FAIL);
#ifdef HITLS_BSL_ERR
            ASSERT_EQ(BSL_ERR_GetLastError(), CRYPT_MEM_ALLOC_FAIL);
            ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif

#ifdef HITLS_BSL_ERR
            BSL_ERR_ClearError();
#endif
            g_pkiWatchDecodePool = true;
            g_pkiInDecodePool = false;
            g_pkiDecNodeFailCountdown = 0;
            g_pkiDecNodeArmListCountdown = hit;
            g_pkiListNodeFailCountdown = 0;
            g_pkiListNodeFailHits = 0;
            g_pkiDecNodeHits = 0;
            STUB_REPLACE(BSL_SAL_Calloc, StubPkiListNodeCalloc);
            int32_t decListRet = HITLS_X509_CertParseBuff(BSL_FORMAT_PEM, &caPemBuf, &extFailCert);
            STUB_RESTORE(BSL_SAL_Calloc);
            g_pkiWatchDecodePool = false;
            g_pkiInDecodePool = false;
            ASSERT_EQ(g_pkiDecNodeHits, hit);
            ASSERT_EQ(g_pkiListNodeFailHits, 1u);
            ASSERT_TRUE(extFailCert == NULL);
            ASSERT_EQ(decListRet, BSL_LIST_MALLOC_FAIL);
#ifdef HITLS_BSL_ERR
            ASSERT_EQ(BSL_ERR_GetLastError(), BSL_LIST_MALLOC_FAIL);
            ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
        }
    }
#endif

EXIT:
    STUB_RESTORE(BSL_SAL_Calloc);
    STUB_RESTORE(BSL_SAL_Dump);
    g_pkiListNodeFailCountdown = 0;
    g_pkiFailExtEntryDump = false;
    g_pkiArmListNodeFailOnExtDump = false;
#if defined(HITLS_CRYPTO_KEY_DECODE_CHAIN) && defined(HITLS_CRYPTO_CODECS) && defined(HITLS_CRYPTO_PROVIDER)
    g_pkiWatchDecodePool = false;
    g_pkiInDecodePool = false;
    g_pkiDecNodeFailCountdown = 0;
    g_pkiDecNodeArmListCountdown = 0;
    BSL_SAL_FREE(caPemRaw);
#endif
#ifdef HITLS_CRYPTO_RSA
    BSL_SAL_FREE(pssCrlRaw);
    BSL_SAL_FREE(pssCertRaw);
#endif
#ifdef HITLS_PKI_PKCS12_PARSE
    HITLS_PKCS12_Free(badP12);
    BSL_LIST_FREE(p12BagList, (BSL_LIST_PFUNC_FREE)HITLS_PKCS12_SafeBagFree);
    HITLS_X509_AttrsFree(p12Attrs, HITLS_PKCS12_AttributesFree);
#endif
#ifdef HITLS_PKI_X509_CSR_ATTR
    BSL_SAL_FREE(attrCsrRaw);
#endif
    BSL_SAL_FREE(csrRaw);
    BSL_SAL_FREE(crlRaw);
    HITLS_X509_CsrFree(badCsr);
    HITLS_X509_CrlFree(badCrl);
    HITLS_X509_CrlFree(validCrl);
    HITLS_X509_CertFree(extFailCert);
    HITLS_X509_CertFree(caCert);
    HITLS_CFG_FreeConfig(insertTlsCfg);
    HITLS_X509_StoreCtxFree(insertStoreCtx);
    HITLS_X509_StoreCtxFree(storeCtx);
    return;
#endif
}
/* END_CASE */
